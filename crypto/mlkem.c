// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "crypto/mlkem.h"

#include "base/bytes.h"
#include "base/cpu.h"
#include "crypto/keccak.h"

#include <string.h>

#if defined(CPU_X86_64)
#include <immintrin.h>
#endif

// ML-KEM-1024 as FIPS 203 specifies it. Each function names the algorithm
// of the standard that it computes.
//
// The scheme works with polynomials of 256 coefficients modulo q = 3329,
// in vectors of four and one matrix of four by four. A coefficient is held
// as a signed number of 16 bits that stands for its residue modulo q.
// Which of the numbers with that residue it is stays open wherever that
// saves a reduction, and each function says the range it takes and the
// range it leaves.
//
// The arithmetic is written twice: in portable C, and for AVX2, where one
// register holds sixteen coefficients. A back end is the list of functions
// in struct mlkem_backend: the two transforms, the product of two vectors,
// the samplers, and the conversions between polynomials and bytes. Every
// function takes and leaves the coefficients in the order of the standard,
// and the two back ends return the same numbers, not only the same
// residues, so each can be checked against the other function by function.
//
// The hashing is done by Keccak, which chooses its own code (keccak.h). It
// is asked for in batches: the sixteen streams of a matrix at once, and
// the eight or nine that the noise is made from.

// The parameters of ML-KEM-1024 (FIPS 203, table 2) and the lengths that
// follow from them.
enum : size_t {
    // n: the coefficients of a polynomial.
    MLKEM_N = 256,
    // k: the polynomials of a vector.
    MLKEM_K = 4,
    // d_u and d_v: the bits that a coefficient of each part of a
    // ciphertext is rounded to.
    MLKEM_DU = 11,
    MLKEM_DV = 5,

    // A polynomial with 12, d_u and d_v bits to a coefficient.
    MLKEM_T_BYTES = MLKEM_N * 12 / 8,
    MLKEM_U_BYTES = MLKEM_N * MLKEM_DU / 8,
    MLKEM_V_BYTES = MLKEM_N * MLKEM_DV / 8,
    // A vector with 12 bits to a coefficient: the key of K-PKE that
    // decrypts, and the encapsulation key without its seed.
    MLKEM_VECTOR_BYTES = MLKEM_K * MLKEM_T_BYTES,

    // The seeds, the hashes and the message of K-PKE.
    MLKEM_SYM_BYTES = 32,
};

static_assert(MLKEM_SEED_BYTES == 2 * MLKEM_SYM_BYTES);
static_assert(MLKEM_ENCAPSULATION_KEY_BYTES == MLKEM_VECTOR_BYTES + MLKEM_SYM_BYTES);
static_assert(MLKEM_DECAPSULATION_KEY_BYTES ==
              MLKEM_VECTOR_BYTES + MLKEM_ENCAPSULATION_KEY_BYTES + 2 * MLKEM_SYM_BYTES);
static_assert(MLKEM_CIPHERTEXT_BYTES == MLKEM_K * MLKEM_U_BYTES + MLKEM_V_BYTES);
static_assert(MLKEM_RANDOM_BYTES == 1 * MLKEM_SYM_BYTES);
static_assert(MLKEM_SHARED_SECRET_BYTES == 1 * MLKEM_SYM_BYTES);

// Where the parts of a decapsulation key begin (algorithm 16): the key of
// K-PKE, the encapsulation key, its hash, and z.
enum : size_t {
    MLKEM_DK_EK = MLKEM_VECTOR_BYTES,
    MLKEM_DK_HASH = MLKEM_DK_EK + MLKEM_ENCAPSULATION_KEY_BYTES,
    MLKEM_DK_Z = MLKEM_DK_HASH + MLKEM_SYM_BYTES,
};

// A product modulo q is computed without a division, by Montgomery's
// method: mlkem_montgomery(a) is a / R modulo q for R = 2^16. So the
// product of two numbers comes out divided by R, and wherever one of them
// is a constant, it is stored as its R-fold, which makes the product come
// out as it is.
enum {
    MLKEM_Q = 3329,
    // 1 / q modulo R, as a signed number.
    MLKEM_QINV = -3327,
    // R^2 modulo q: a product with it multiplies by R.
    MLKEM_R2 = 1353,
    // 2^26 / q, rounded.
    MLKEM_BARRETT = 20159,
    // q / 2, rounded up: the coefficient that stands for a 1 of a message.
    MLKEM_HALF = 1665,
    // The constants of the last layer of the inverse transform, R-fold.
    // The transform ends with a division by 128, which is a product with
    // 3303 (algorithm 10); here the last layer has it in its two products,
    // 3303 and 3303 times the zeta of the layer.
    MLKEM_UNSCALE = 512,
    MLKEM_UNSCALE_ZETA = -266,
    // 2^(16 + d) / q, rounded down, for the d that coefficients are
    // rounded to: what mlkem_compress multiplies with.
    MLKEM_COMPRESS_11 = 40317,
    MLKEM_COMPRESS_5 = 629,
};

// Two things that the standard of C leaves to the compiler are relied on
// below, as the compilers in use define them: a conversion to a signed
// type keeps the low bits, and a shift of a negative number to the right
// keeps its sign.
static_assert((int16_t)0x18000 == -0x8000 && (int32_t)0x80000000 < 0 && -2 >> 1 == -1);

// A polynomial. For the AVX2 code it lies where a register can be loaded
// from at once.
struct mlkem_poly {
    alignas(32) int16_t c[MLKEM_N];
};

// A polynomial in the form that mlkem_backend.dot takes its second factor
// in.
//
// The product of two polynomials that have been transformed is 128
// products of two numbers each (algorithm 11): the pair (a0, a1) times the
// pair (b0, b1) is (a0 b0 + a1 b1 gamma, a0 b1 + a1 b0), with a gamma that
// belongs to the pair (algorithm 12). `straight` holds the pairs
// (b0, b1 gamma) and `crossed` the pairs (b1, b0), so that either half of
// a product is the sum of two products of numbers that lie side by side.
// All of them are R-fold, for the one reduction that follows the sums.
struct mlkem_prepared {
    struct mlkem_poly straight;
    struct mlkem_poly crossed;
};

// zeta^BitRev7(i) for i = 0 to 127, R-fold: the constants of the transforms
// (FIPS 203, appendix A).
static const int16_t mlkem_zetas[MLKEM_N / 2] = {
    -1044, -758,  -359,  -1517, 1493,  1422,  287,   202,   -171,  622,   1577,  182,   962,
    -1202, -1474, 1468,  573,   -1325, 264,   383,   -829,  1458,  -1602, -130,  -681,  1017,
    732,   608,   -1542, 411,   -205,  -1571, 1223,  652,   -552,  1015,  -1293, 1491,  -282,
    -1544, 516,   -8,    -320,  -666,  -1618, -1162, 126,   1469,  -853,  -90,   -271,  830,
    107,   -1421, -247,  -951,  -398,  961,   -1508, -725,  448,   -1065, 677,   -1275, -1103,
    430,   555,   843,   -1251, 871,   1550,  105,   422,   587,   177,   -235,  -291,  -460,
    1574,  1653,  -246,  778,   1159,  -147,  -777,  1483,  -602,  1119,  -1590, 644,   -872,
    349,   418,   329,   -156,  -75,   817,   1097,  603,   610,   1322,  -1285, -1465, 384,
    -1215, -136,  1218,  -1335, -874,  220,   -1187, -1659, -1185, -1530, -1278, 794,   -1510,
    -854,  -870,  478,   -108,  -308,  996,   991,   958,   -1460, 1522,  1628,
};

// zeta^(2 BitRev7(i) + 1) for i = 0 to 127, times R^2: the gamma of each
// pair in a product, with the factor that mlkem_prepared asks for.
static const int16_t mlkem_gammas[MLKEM_N / 2] = {
    -302,  302,   495,   -495,  -174,  174,   -1236, 1236,  1076,  -1076, -507,  507,   -306,
    306,   237,   -237,  -1140, 1140,  -292,  292,   1636,  -1636, -1006, 1006,  865,   -865,
    864,   -864,  1270,  -1270, -1310, 1310,  491,   -491,  44,    -44,   -1569, 1569,  334,
    -334,  -1088, 1088,  -267,  267,   -693,  693,   243,   -243,  -1211, 1211,  122,   -122,
    1551,  -1551, -1495, 1495,  -293,  293,   -589,  589,   -257,  257,   -1596, 1596,  -724,
    724,   -92,   92,    -351,  351,   -1001, 1001,  1367,  -1367, -47,   47,    1449,  -1449,
    -1416, 1416,  111,   -111,  -1163, 1163,  86,    -86,   -1111, 1111,  310,   -310,  21,
    -21,   840,   -840,  916,   -916,  -1248, 1248,  -600,  600,   -697,  697,   -15,   15,
    -1506, 1506,  -596,  596,   -537,  537,   318,   -318,  -434,  434,   -1361, 1361,  -1176,
    1176,  715,   -715,  -1452, 1452,  -442,  442,   -1035, 1035,  1487,  -1487,
};

// a / R modulo q, in (-q, q), for a of less than 2^15 q in size.
//
// A multiple of q is taken off a that leaves a multiple of R: m q, for the
// m that is a / q modulo R, as a signed number of 16 bits. That m is
// computed in the high half of 32 bits and brought down from there with its
// sign. Written as a product of 16 bits, it is compiled into a product in
// part of a register, and every reduction then waits for the one before.
static inline int16_t mlkem_montgomery(int32_t a)
{
    const int32_t m = (int32_t)((uint32_t)a * ((uint32_t)MLKEM_QINV << 16)) >> 16;

    return (int16_t)((a - m * MLKEM_Q) >> 16);
}

// a b / R modulo q, in (-q, q), where one of the two is below q in size:
// the product of a number and a constant that is stored R-fold.
static inline int16_t mlkem_multiply(int16_t a, int16_t b)
{
    return mlkem_montgomery((int32_t)a * b);
}

// The number with the residue of a that is nearest to zero: at most 1664
// in size.
static inline int16_t mlkem_barrett(int16_t a)
{
    const int32_t multiple = (a * MLKEM_BARRETT + (1 << 25)) >> 26;

    return (int16_t)(a - multiple * MLKEM_Q);
}

// The residue of a: in [0, q).
static inline int16_t mlkem_canonical(int16_t a)
{
    const int16_t nearest = mlkem_barrett(a);

    return (int16_t)(nearest + (MLKEM_Q & nearest >> 15));
}

// Compress_d (FIPS 203, section 4.2.1): x 2^d / q, rounded, modulo 2^d, for
// a residue x. The quotient is estimated by a product, which falls short
// of it by less than x / 2^16, and so by less than 0.06: the estimate is
// the quotient rounded down, or one less where x 2^d is that little above
// a multiple of q. Either way it is one short of the rounded quotient
// exactly where more than half of q is left of x 2^d. There is no division
// here, whose time could tell x.
static inline uint16_t mlkem_compress(int16_t x, unsigned d, uint32_t multiplier)
{
    const uint32_t estimate = (uint32_t)x * multiplier >> 16;
    const uint32_t rest = ((uint32_t)x << d) - estimate * MLKEM_Q;
    const uint32_t rounded = estimate + ((MLKEM_Q / 2 - rest) >> 31);

    return (uint16_t)(rounded & ((1u << d) - 1));
}

// Decompress_d: y q / 2^d, rounded.
static inline int16_t mlkem_decompress(uint16_t y, unsigned d)
{
    return (int16_t)(((uint32_t)y * MLKEM_Q + (1u << (d - 1))) >> d);
}

// Algorithm 5 for numbers below 2^d: the numbers as bits, the lowest bit of
// each first, in bytes that fill from their lowest bit. Four bytes are
// written at a time, and the bits of 256 numbers are a multiple of those.
[[gnu::always_inline]] static inline void mlkem_pack(uint8_t *out,
                                                     const uint16_t values[static MLKEM_N],
                                                     unsigned d)
{
    uint64_t held = 0;
    unsigned bits = 0;

    for (size_t i = 0; i < MLKEM_N; i++) {
        held |= (uint64_t)values[i] << bits;
        bits += d;
        if (bits >= 32) {
            store32_le(out, (uint32_t)held);
            out += 4;
            held >>= 32;
            bits -= 32;
        }
    }
}

// Algorithm 6 without its reduction: 256 numbers of d bits each.
[[gnu::always_inline]] static inline void mlkem_unpack(uint16_t values[static MLKEM_N],
                                                       const uint8_t *in, unsigned d)
{
    uint64_t held = 0;
    unsigned bits = 0;

    for (size_t i = 0; i < MLKEM_N; i++) {
        if (bits < d) {
            held |= (uint64_t)load32_le(in) << bits;
            in += 4;
            bits += 32;
        }
        values[i] = (uint16_t)(held & ((1u << d) - 1));
        held >>= d;
        bits -= d;
    }
}

// A stream that a polynomial of the matrix is sampled from is three blocks
// of SHAKE128 to begin with. Its bytes hold 336 numbers of 12 bits, of
// which those below q are taken: 273 on average, and 256 are needed. One
// stream in 140 has fewer and is read on, block by block.
enum : size_t {
    MLKEM_STREAM_BYTES = 3 * 168,
    MLKEM_CANDIDATES = MLKEM_STREAM_BYTES * 8 / 12,
    // The AVX2 code loads 32 bytes where it uses 24, so a stream has room
    // for the 8 that the last load reads beyond it.
    MLKEM_STREAM_ROOM = MLKEM_STREAM_BYTES + 8,
    // A polynomial of the noise is sampled from this many bytes of
    // SHAKE256, four bits to a coefficient (eta is 2 throughout).
    MLKEM_NOISE_BYTES = MLKEM_N / 2,
};

// The portable back end.

// Algorithm 9. Takes coefficients in (-q, q) and leaves them below 8q in
// size: each of the seven layers adds less than q, and none reduces.
static void mlkem_ntt_portable(struct mlkem_poly *f)
{
    size_t i = 1;

    for (size_t len = MLKEM_N / 2; len >= 2; len /= 2) {
        for (size_t start = 0; start < MLKEM_N; start += 2 * len) {
            const int16_t zeta = mlkem_zetas[i++];

            for (size_t j = start; j < start + len; j++) {
                const int16_t t = mlkem_multiply(f->c[j + len], zeta);

                f->c[j + len] = (int16_t)(f->c[j] - t);
                f->c[j] = (int16_t)(f->c[j] + t);
            }
        }
    }
}

// Algorithm 10. Takes coefficients in (-q, q) and leaves them there.
//
// A layer doubles the size that a sum can have. Three layers take it to
// 8q, which a coefficient still holds; then all are reduced, to at most
// half of q, and the four layers that remain take it to 8q again.
static void mlkem_ntt_inverse_portable(struct mlkem_poly *f)
{
    size_t i = MLKEM_N / 2 - 1;

    for (size_t len = 2; len <= MLKEM_N / 4; len *= 2) {
        for (size_t start = 0; start < MLKEM_N; start += 2 * len) {
            const int16_t zeta = mlkem_zetas[i--];

            for (size_t j = start; j < start + len; j++) {
                const int16_t t = f->c[j];

                f->c[j] = (int16_t)(t + f->c[j + len]);
                f->c[j + len] = mlkem_multiply((int16_t)(f->c[j + len] - t), zeta);
            }
        }
        if (len == 8) {
            for (size_t j = 0; j < MLKEM_N; j++) {
                f->c[j] = mlkem_barrett(f->c[j]);
            }
        }
    }
    // The last layer, with the division by 128 in its products.
    for (size_t j = 0; j < MLKEM_N / 2; j++) {
        const int16_t t = f->c[j];

        f->c[j] = mlkem_multiply((int16_t)(t + f->c[j + MLKEM_N / 2]), MLKEM_UNSCALE);
        f->c[j + MLKEM_N / 2] =
            mlkem_multiply((int16_t)(f->c[j + MLKEM_N / 2] - t), MLKEM_UNSCALE_ZETA);
    }
}

// Takes any coefficients and leaves them in (-q, q).
static void mlkem_prepare_portable(struct mlkem_prepared *out, const struct mlkem_poly *f)
{
    for (size_t i = 0; i < MLKEM_N / 2; i++) {
        const int16_t b0 = mlkem_multiply(f->c[2 * i], MLKEM_R2);
        const int16_t b1 = mlkem_multiply(f->c[2 * i + 1], MLKEM_R2);

        out->straight.c[2 * i] = b0;
        out->straight.c[2 * i + 1] = mlkem_multiply(f->c[2 * i + 1], mlkem_gammas[i]);
        out->crossed.c[2 * i] = b1;
        out->crossed.c[2 * i + 1] = b0;
    }
}

// The product of two vectors: the sum of the four products of their
// polynomials, each by algorithm 11. The coefficients of `a` are in
// (-q, q), and so are those of the product.
//
// The sixteen products of numbers behind a coefficient are added up as
// they are, and the sum is reduced once. It stays below 8 q^2, which is
// less than the 2^15 q that the reduction takes.
static void mlkem_dot_portable(struct mlkem_poly *out, const struct mlkem_poly a[static MLKEM_K],
                               const struct mlkem_prepared b[static MLKEM_K])
{
    for (size_t i = 0; i < MLKEM_N / 2; i++) {
        int32_t even = 0;
        int32_t odd = 0;

        for (size_t k = 0; k < MLKEM_K; k++) {
            const int32_t a0 = a[k].c[2 * i];
            const int32_t a1 = a[k].c[2 * i + 1];

            even += a0 * b[k].straight.c[2 * i] + a1 * b[k].straight.c[2 * i + 1];
            odd += a0 * b[k].crossed.c[2 * i] + a1 * b[k].crossed.c[2 * i + 1];
        }
        out->c[2 * i] = mlkem_montgomery(even);
        out->c[2 * i + 1] = mlkem_montgomery(odd);
    }
}

// Algorithm 6 for 12 bits: the coefficients of a key, reduced into [0, q).
// Returns whether all of them were below q as they came, which is what
// section 7.2 asks of an encapsulation key.
static bool mlkem_decode12_portable(struct mlkem_poly *f, const uint8_t in[static MLKEM_T_BYTES])
{
    uint16_t values[MLKEM_N];
    int16_t below = -1;

    mlkem_unpack(values, in, 12);
    for (size_t i = 0; i < MLKEM_N; i++) {
        const int16_t over = (int16_t)(values[i] - MLKEM_Q);
        // All ones where the number is below q.
        const int16_t mask = (int16_t)(over >> 15);

        below = (int16_t)(below & mask);
        f->c[i] = (int16_t)(over + (MLKEM_Q & mask));
    }
    return below != 0;
}

// Algorithm 5 for 12 bits, of the residues of any coefficients.
static void mlkem_encode12_portable(uint8_t out[static MLKEM_T_BYTES], const struct mlkem_poly *f)
{
    uint16_t values[MLKEM_N];

    for (size_t i = 0; i < MLKEM_N; i++) {
        values[i] = (uint16_t)mlkem_canonical(f->c[i]);
    }
    mlkem_pack(out, values, 12);
}

// A polynomial of the first part of a ciphertext: the residues of any
// coefficients, rounded to d_u bits and encoded.
static void mlkem_compress_u_portable(uint8_t out[static MLKEM_U_BYTES],
                                      const struct mlkem_poly *f)
{
    uint16_t values[MLKEM_N];

    for (size_t i = 0; i < MLKEM_N; i++) {
        values[i] = mlkem_compress(mlkem_canonical(f->c[i]), MLKEM_DU, MLKEM_COMPRESS_11);
    }
    mlkem_pack(out, values, MLKEM_DU);
}

// The polynomial of the second part, with d_v bits.
static void mlkem_compress_v_portable(uint8_t out[static MLKEM_V_BYTES],
                                      const struct mlkem_poly *f)
{
    uint16_t values[MLKEM_N];

    for (size_t i = 0; i < MLKEM_N; i++) {
        values[i] = mlkem_compress(mlkem_canonical(f->c[i]), MLKEM_DV, MLKEM_COMPRESS_5);
    }
    mlkem_pack(out, values, MLKEM_DV);
}

// The reverse of the two: coefficients in [0, q).
static void mlkem_decompress_u_portable(struct mlkem_poly *f,
                                        const uint8_t in[static MLKEM_U_BYTES])
{
    uint16_t values[MLKEM_N];

    mlkem_unpack(values, in, MLKEM_DU);
    for (size_t i = 0; i < MLKEM_N; i++) {
        f->c[i] = mlkem_decompress(values[i], MLKEM_DU);
    }
}

static void mlkem_decompress_v_portable(struct mlkem_poly *f,
                                        const uint8_t in[static MLKEM_V_BYTES])
{
    uint16_t values[MLKEM_N];

    mlkem_unpack(values, in, MLKEM_DV);
    for (size_t i = 0; i < MLKEM_N; i++) {
        f->c[i] = mlkem_decompress(values[i], MLKEM_DV);
    }
}

// A message as a polynomial: Decompress_1 of its bits, which is half of q
// for a 1.
static void mlkem_from_message_portable(struct mlkem_poly *f,
                                        const uint8_t message[static MLKEM_SYM_BYTES])
{
    uint16_t values[MLKEM_N];

    mlkem_unpack(values, message, 1);
    for (size_t i = 0; i < MLKEM_N; i++) {
        f->c[i] = (int16_t)(-values[i] & MLKEM_HALF);
    }
}

// The message of a polynomial with any coefficients: Compress_1 of their
// residues, which is 1 for those nearer to half of q than to 0 or to q,
// the numbers from 833 to 2496.
static void mlkem_to_message_portable(uint8_t message[static MLKEM_SYM_BYTES],
                                      const struct mlkem_poly *f)
{
    uint16_t values[MLKEM_N];

    for (size_t i = 0; i < MLKEM_N; i++) {
        const int16_t x = mlkem_canonical(f->c[i]);

        // Both differences are negative for a number in that range.
        values[i] = (uint16_t)(((832 - x) & (x - 2497)) >> 15 & 1);
    }
    mlkem_pack(message, values, 1);
}

// Algorithm 8 for eta = 2: a coefficient is the sum of two bits less the
// sum of the next two.
static void mlkem_noise_portable(struct mlkem_poly *f, const uint8_t in[static MLKEM_NOISE_BYTES])
{
    for (size_t i = 0; i < MLKEM_NOISE_BYTES; i++) {
        // The sums of each two bits of a byte, in their place.
        const unsigned sums = (in[i] & 0x55u) + (in[i] >> 1 & 0x55u);

        f->c[2 * i] = (int16_t)((int)(sums & 3) - (int)(sums >> 2 & 3));
        f->c[2 * i + 1] = (int16_t)((int)(sums >> 4 & 3) - (int)(sums >> 6));
    }
}

// The loop of algorithm 7 over the three blocks that a stream begins
// with: writes the numbers below q in their order and returns how many
// they are. Every number is written where the next accepted one belongs,
// and stays if it is one.
static size_t mlkem_uniform_portable(int16_t accepted[static MLKEM_CANDIDATES],
                                     const uint8_t stream[static MLKEM_STREAM_ROOM])
{
    size_t count = 0;

    for (size_t at = 0; at < MLKEM_STREAM_BYTES; at += 3) {
        const int16_t d1 = (int16_t)(stream[at] | (stream[at + 1] & 15) << 8);
        const int16_t d2 = (int16_t)(stream[at + 1] >> 4 | stream[at + 2] << 4);

        accepted[count] = d1;
        count += d1 < MLKEM_Q;
        accepted[count] = d2;
        count += d2 < MLKEM_Q;
    }
    return count;
}

#if defined(CPU_X86_64)

// The AVX2 back end. A polynomial is sixteen registers of sixteen
// coefficients.

enum : size_t { MLKEM_REGISTERS = MLKEM_N / 16 };

#define MLKEM_AVX2 [[gnu::always_inline, gnu::target("avx2,bmi,bmi2")]] static inline

MLKEM_AVX2 __m256i mlkem_load_avx2(const struct mlkem_poly *f, size_t i)
{
    return _mm256_load_si256((const __m256i *)&f->c[16 * i]);
}

MLKEM_AVX2 void mlkem_store_avx2(struct mlkem_poly *f, size_t i, __m256i x)
{
    _mm256_store_si256((__m256i *)&f->c[16 * i], x);
}

// mlkem_multiply for sixteen numbers, where the second factor comes with
// its product with 1 / q modulo R. The 32 bits of a product are never
// formed: the low half of each of the two that are subtracted is the same,
// so the difference of the high halves is the result.
MLKEM_AVX2 __m256i mlkem_multiply_avx2(__m256i a, __m256i b, __m256i b_qinv)
{
    const __m256i q = _mm256_set1_epi16(MLKEM_Q);
    const __m256i m = _mm256_mullo_epi16(a, b_qinv);

    return _mm256_sub_epi16(_mm256_mulhi_epi16(a, b), _mm256_mulhi_epi16(m, q));
}

MLKEM_AVX2 __m256i mlkem_barrett_avx2(__m256i a)
{
    __m256i multiple = _mm256_mulhi_epi16(a, _mm256_set1_epi16(MLKEM_BARRETT));

    multiple = _mm256_srai_epi16(_mm256_add_epi16(multiple, _mm256_set1_epi16(1 << 9)), 10);
    return _mm256_sub_epi16(a, _mm256_mullo_epi16(multiple, _mm256_set1_epi16(MLKEM_Q)));
}

MLKEM_AVX2 __m256i mlkem_canonical_avx2(__m256i a)
{
    const __m256i nearest = mlkem_barrett_avx2(a);

    return _mm256_add_epi16(
        nearest, _mm256_and_si256(_mm256_srai_epi16(nearest, 15), _mm256_set1_epi16(MLKEM_Q)));
}

MLKEM_AVX2 __m256i mlkem_compress_avx2(__m256i x, int d, int multiplier)
{
    const __m256i estimate = _mm256_mulhi_epu16(x, _mm256_set1_epi16((int16_t)multiplier));
    const __m256i rest = _mm256_sub_epi16(
        _mm256_slli_epi16(x, d), _mm256_mullo_epi16(estimate, _mm256_set1_epi16(MLKEM_Q)));
    // A comparison gives -1 where it holds.
    const __m256i rounded =
        _mm256_sub_epi16(estimate, _mm256_cmpgt_epi16(rest, _mm256_set1_epi16(MLKEM_Q / 2)));

    return _mm256_and_si256(rounded, _mm256_set1_epi16((int16_t)((1 << d) - 1)));
}

// One step of a layer of algorithm 9, for sixteen pairs: a and b become
// a + b zeta and a - b zeta.
MLKEM_AVX2 void mlkem_butterfly_avx2(__m256i *a, __m256i *b, __m256i zeta, __m256i zeta_qinv)
{
    const __m256i t = mlkem_multiply_avx2(*b, zeta, zeta_qinv);

    *b = _mm256_sub_epi16(*a, t);
    *a = _mm256_add_epi16(*a, t);
}

// One step of a layer of algorithm 10: a and b become a + b and
// (b - a) zeta.
MLKEM_AVX2 void mlkem_inverse_butterfly_avx2(__m256i *a, __m256i *b, __m256i zeta,
                                             __m256i zeta_qinv)
{
    const __m256i t = *a;

    *a = _mm256_add_epi16(t, *b);
    *b = mlkem_multiply_avx2(_mm256_sub_epi16(*b, t), zeta, zeta_qinv);
}

// In the layers of length 16 and more, the two numbers of a step lie in
// different registers at the same place. In those of length 8, 4 and 2
// they lie in one register, and the functions below move them apart: each
// takes two registers that hold 32 coefficients and deals them out anew.
//
// Before the layer of length 8: the first holds the first half of each of
// the two, the second the second halves. Done twice, this puts everything
// back.
MLKEM_AVX2 void mlkem_deal8_avx2(__m256i *a, __m256i *b)
{
    const __m256i first = _mm256_permute2x128_si256(*a, *b, 0x20);

    *b = _mm256_permute2x128_si256(*a, *b, 0x31);
    *a = first;
}

// Before the layer of length 4, after mlkem_deal8_avx2: the first holds
// the first four of every eight, the second the last four. This too puts
// everything back when it is done twice.
MLKEM_AVX2 void mlkem_deal4_avx2(__m256i *a, __m256i *b)
{
    const __m256i first = _mm256_unpacklo_epi64(*a, *b);

    *b = _mm256_unpackhi_epi64(*a, *b);
    *a = first;
}

// Before the layer of length 2, after the two above: the first holds the
// first two of every four, the second the last two. The fours follow each
// other as 0, 2, 1, 3 and 4, 6, 5, 7 of the eight that a register holds.
MLKEM_AVX2 void mlkem_deal2_avx2(__m256i *a, __m256i *b)
{
    const __m256 x = _mm256_castsi256_ps(*a);
    const __m256 y = _mm256_castsi256_ps(*b);

    *a = _mm256_castps_si256(_mm256_shuffle_ps(x, y, 0x88));
    *b = _mm256_castps_si256(_mm256_shuffle_ps(x, y, 0xdd));
}

// Undoes mlkem_deal2_avx2.
MLKEM_AVX2 void mlkem_undeal2_avx2(__m256i *a, __m256i *b)
{
    const __m256i first = _mm256_unpacklo_epi32(*a, *b);

    *b = _mm256_unpackhi_epi32(*a, *b);
    *a = first;
}

// The constants of a step in those three layers: 2, 4 or 8 that follow
// each other in the table, each in the lanes that `order` gives it. Eight
// are loaded whichever it is: the table goes on that far from every place
// that a step takes its constants from.
MLKEM_AVX2 __m256i mlkem_zetas_avx2(const int16_t *zetas, __m256i order)
{
    return _mm256_shuffle_epi8(
        _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)zetas)), order);
}

// The layers of length 16 to 2 of algorithm 9 for 32 coefficients that
// follow each other: the eighth of a polynomial with the index `part`.
MLKEM_AVX2 void mlkem_ntt_part_avx2(__m256i *a, __m256i *b, size_t part)
{
    const __m256i qinv = _mm256_set1_epi16(MLKEM_QINV);
    // The constants in the order of the table, each for the lanes of its
    // steps: 8 lanes, 4 lanes, and 2 lanes in the order that
    // mlkem_deal2_avx2 leaves.
    const __m256i order8 =
        _mm256_setr_epi8(0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 2, 3, 2, 3, 2, 3,
                         2, 3, 2, 3, 2, 3, 2, 3, 2, 3);
    const __m256i order4 =
        _mm256_setr_epi8(0, 1, 0, 1, 0, 1, 0, 1, 2, 3, 2, 3, 2, 3, 2, 3, 4, 5, 4, 5, 4, 5,
                         4, 5, 6, 7, 6, 7, 6, 7, 6, 7);
    const __m256i order2 =
        _mm256_setr_epi8(0,  1,  0,  1,  4,  5,  4,  5,  2,  3,  2,  3,  6,  7,  6,  7,
                         8,  9,  8,  9,  12, 13, 12, 13, 10, 11, 10, 11, 14, 15, 14, 15);
    __m256i zeta;

    zeta = _mm256_set1_epi16(mlkem_zetas[8 + part]);
    mlkem_butterfly_avx2(a, b, zeta, _mm256_mullo_epi16(zeta, qinv));

    mlkem_deal8_avx2(a, b);
    zeta = mlkem_zetas_avx2(&mlkem_zetas[16 + 2 * part], order8);
    mlkem_butterfly_avx2(a, b, zeta, _mm256_mullo_epi16(zeta, qinv));

    mlkem_deal4_avx2(a, b);
    zeta = mlkem_zetas_avx2(&mlkem_zetas[32 + 4 * part], order4);
    mlkem_butterfly_avx2(a, b, zeta, _mm256_mullo_epi16(zeta, qinv));

    mlkem_deal2_avx2(a, b);
    zeta = mlkem_zetas_avx2(&mlkem_zetas[64 + 8 * part], order2);
    mlkem_butterfly_avx2(a, b, zeta, _mm256_mullo_epi16(zeta, qinv));

    mlkem_undeal2_avx2(a, b);
    mlkem_deal4_avx2(a, b);
    mlkem_deal8_avx2(a, b);
}

[[gnu::target("avx2,bmi,bmi2")]] static void mlkem_ntt_avx2(struct mlkem_poly *f)
{
    const __m256i qinv = _mm256_set1_epi16(MLKEM_QINV);
    __m256i zeta[3];
    __m256i zeta_qinv[3];

    // The layers of length 128 and 64, for four registers that lie a
    // quarter of the polynomial apart.
    for (size_t k = 0; k < 3; k++) {
        zeta[k] = _mm256_set1_epi16(mlkem_zetas[1 + k]);
        zeta_qinv[k] = _mm256_mullo_epi16(zeta[k], qinv);
    }
    for (size_t i = 0; i < MLKEM_REGISTERS / 4; i++) {
        __m256i a = mlkem_load_avx2(f, i);
        __m256i b = mlkem_load_avx2(f, i + 4);
        __m256i c = mlkem_load_avx2(f, i + 8);
        __m256i d = mlkem_load_avx2(f, i + 12);

        mlkem_butterfly_avx2(&a, &c, zeta[0], zeta_qinv[0]);
        mlkem_butterfly_avx2(&b, &d, zeta[0], zeta_qinv[0]);
        mlkem_butterfly_avx2(&a, &b, zeta[1], zeta_qinv[1]);
        mlkem_butterfly_avx2(&c, &d, zeta[2], zeta_qinv[2]);
        mlkem_store_avx2(f, i, a);
        mlkem_store_avx2(f, i + 4, b);
        mlkem_store_avx2(f, i + 8, c);
        mlkem_store_avx2(f, i + 12, d);
    }
    // The layer of length 32 for each quarter, and the rest for its halves.
    for (size_t i = 0; i < MLKEM_REGISTERS / 4; i++) {
        __m256i a = mlkem_load_avx2(f, 4 * i);
        __m256i b = mlkem_load_avx2(f, 4 * i + 1);
        __m256i c = mlkem_load_avx2(f, 4 * i + 2);
        __m256i d = mlkem_load_avx2(f, 4 * i + 3);

        zeta[0] = _mm256_set1_epi16(mlkem_zetas[4 + i]);
        zeta_qinv[0] = _mm256_mullo_epi16(zeta[0], qinv);
        mlkem_butterfly_avx2(&a, &c, zeta[0], zeta_qinv[0]);
        mlkem_butterfly_avx2(&b, &d, zeta[0], zeta_qinv[0]);
        mlkem_ntt_part_avx2(&a, &b, 2 * i);
        mlkem_ntt_part_avx2(&c, &d, 2 * i + 1);
        mlkem_store_avx2(f, 4 * i, a);
        mlkem_store_avx2(f, 4 * i + 1, b);
        mlkem_store_avx2(f, 4 * i + 2, c);
        mlkem_store_avx2(f, 4 * i + 3, d);
    }
}

// The layers of length 2 to 16 of algorithm 10 for the eighth of a
// polynomial with the index `part`. Algorithm 10 takes the constants from
// the end of the table backwards, so the ones of a step are found at
// descending places, and the orders below turn them round.
MLKEM_AVX2 void mlkem_ntt_inverse_part_avx2(__m256i *a, __m256i *b, size_t part)
{
    const __m256i qinv = _mm256_set1_epi16(MLKEM_QINV);
    const __m256i order2 =
        _mm256_setr_epi8(14, 15, 14, 15, 10, 11, 10, 11, 12, 13, 12, 13, 8, 9, 8, 9,
                         6,  7,  6,  7,  2,  3,  2,  3,  4,  5,  4,  5,  0, 1, 0, 1);
    const __m256i order4 =
        _mm256_setr_epi8(6, 7, 6, 7, 6, 7, 6, 7, 4, 5, 4, 5, 4, 5, 4, 5, 2, 3, 2, 3, 2, 3,
                         2, 3, 0, 1, 0, 1, 0, 1, 0, 1);
    const __m256i order8 =
        _mm256_setr_epi8(2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 0, 1, 0, 1, 0, 1,
                         0, 1, 0, 1, 0, 1, 0, 1, 0, 1);
    __m256i zeta;

    mlkem_deal8_avx2(a, b);
    mlkem_deal4_avx2(a, b);
    mlkem_deal2_avx2(a, b);
    zeta = mlkem_zetas_avx2(&mlkem_zetas[120 - 8 * part], order2);
    mlkem_inverse_butterfly_avx2(a, b, zeta, _mm256_mullo_epi16(zeta, qinv));

    mlkem_undeal2_avx2(a, b);
    zeta = mlkem_zetas_avx2(&mlkem_zetas[60 - 4 * part], order4);
    mlkem_inverse_butterfly_avx2(a, b, zeta, _mm256_mullo_epi16(zeta, qinv));

    mlkem_deal4_avx2(a, b);
    zeta = mlkem_zetas_avx2(&mlkem_zetas[30 - 2 * part], order8);
    mlkem_inverse_butterfly_avx2(a, b, zeta, _mm256_mullo_epi16(zeta, qinv));

    mlkem_deal8_avx2(a, b);
    *a = mlkem_barrett_avx2(*a);
    *b = mlkem_barrett_avx2(*b);
    zeta = _mm256_set1_epi16(mlkem_zetas[15 - part]);
    mlkem_inverse_butterfly_avx2(a, b, zeta, _mm256_mullo_epi16(zeta, qinv));
}

[[gnu::target("avx2,bmi,bmi2")]] static void mlkem_ntt_inverse_avx2(struct mlkem_poly *f)
{
    const __m256i qinv = _mm256_set1_epi16(MLKEM_QINV);
    __m256i zeta[2];
    __m256i zeta_qinv[2];

    for (size_t i = 0; i < MLKEM_REGISTERS / 4; i++) {
        __m256i a = mlkem_load_avx2(f, 4 * i);
        __m256i b = mlkem_load_avx2(f, 4 * i + 1);
        __m256i c = mlkem_load_avx2(f, 4 * i + 2);
        __m256i d = mlkem_load_avx2(f, 4 * i + 3);

        mlkem_ntt_inverse_part_avx2(&a, &b, 2 * i);
        mlkem_ntt_inverse_part_avx2(&c, &d, 2 * i + 1);
        zeta[0] = _mm256_set1_epi16(mlkem_zetas[7 - i]);
        zeta_qinv[0] = _mm256_mullo_epi16(zeta[0], qinv);
        mlkem_inverse_butterfly_avx2(&a, &c, zeta[0], zeta_qinv[0]);
        mlkem_inverse_butterfly_avx2(&b, &d, zeta[0], zeta_qinv[0]);
        mlkem_store_avx2(f, 4 * i, a);
        mlkem_store_avx2(f, 4 * i + 1, b);
        mlkem_store_avx2(f, 4 * i + 2, c);
        mlkem_store_avx2(f, 4 * i + 3, d);
    }
    // The layer of length 64, and the last one with the division by 128 in
    // its products.
    for (size_t k = 0; k < 2; k++) {
        zeta[k] = _mm256_set1_epi16(mlkem_zetas[3 - k]);
        zeta_qinv[k] = _mm256_mullo_epi16(zeta[k], qinv);
    }
    const __m256i unscale = _mm256_set1_epi16(MLKEM_UNSCALE);
    const __m256i unscale_qinv = _mm256_mullo_epi16(unscale, qinv);
    const __m256i unscale_zeta = _mm256_set1_epi16(MLKEM_UNSCALE_ZETA);
    const __m256i unscale_zeta_qinv = _mm256_mullo_epi16(unscale_zeta, qinv);

    for (size_t i = 0; i < MLKEM_REGISTERS / 4; i++) {
        __m256i a = mlkem_load_avx2(f, i);
        __m256i b = mlkem_load_avx2(f, i + 4);
        __m256i c = mlkem_load_avx2(f, i + 8);
        __m256i d = mlkem_load_avx2(f, i + 12);

        mlkem_inverse_butterfly_avx2(&a, &b, zeta[0], zeta_qinv[0]);
        mlkem_inverse_butterfly_avx2(&c, &d, zeta[1], zeta_qinv[1]);
        mlkem_store_avx2(
            f, i, mlkem_multiply_avx2(_mm256_add_epi16(a, c), unscale, unscale_qinv));
        mlkem_store_avx2(
            f, i + 4, mlkem_multiply_avx2(_mm256_add_epi16(b, d), unscale, unscale_qinv));
        mlkem_store_avx2(f, i + 8,
                         mlkem_multiply_avx2(_mm256_sub_epi16(c, a), unscale_zeta,
                                             unscale_zeta_qinv));
        mlkem_store_avx2(f, i + 12,
                         mlkem_multiply_avx2(_mm256_sub_epi16(d, b), unscale_zeta,
                                             unscale_zeta_qinv));
    }
}

[[gnu::target("avx2,bmi,bmi2")]]
static void mlkem_prepare_avx2(struct mlkem_prepared *out, const struct mlkem_poly *f)
{
    const __m256i qinv = _mm256_set1_epi16(MLKEM_QINV);
    const __m256i r2 = _mm256_set1_epi16(MLKEM_R2);
    const __m256i r2_qinv = _mm256_mullo_epi16(r2, qinv);
    // The two numbers of every pair change places.
    const __m256i cross =
        _mm256_setr_epi8(2,  3,  0,  1,  6,  7,  4,  5,  10, 11, 8,  9,  14, 15, 12, 13,
                         2,  3,  0,  1,  6,  7,  4,  5,  10, 11, 8,  9,  14, 15, 12, 13);

    for (size_t i = 0; i < MLKEM_REGISTERS; i++) {
        const __m256i x = mlkem_load_avx2(f, i);
        // R^2 for the first number of each pair and the gamma of the pair
        // for the second.
        const __m256i gammas = _mm256_cvtepu16_epi32(
            _mm_loadu_si128((const __m128i *)&mlkem_gammas[8 * i]));
        const __m256i factors =
            _mm256_or_si256(_mm256_slli_epi32(gammas, 16), _mm256_set1_epi32(MLKEM_R2));

        mlkem_store_avx2(&out->straight, i,
                         mlkem_multiply_avx2(x, factors, _mm256_mullo_epi16(factors, qinv)));
        mlkem_store_avx2(&out->crossed, i,
                         _mm256_shuffle_epi8(mlkem_multiply_avx2(x, r2, r2_qinv), cross));
    }
}

[[gnu::target("avx2,bmi,bmi2")]]
static void mlkem_dot_avx2(struct mlkem_poly *out, const struct mlkem_poly a[static MLKEM_K],
                           const struct mlkem_prepared b[static MLKEM_K])
{
    const __m256i qinv = _mm256_set1_epi16(MLKEM_QINV);
    // q for the first of each two numbers and nothing for the second.
    const __m256i q = _mm256_set1_epi32(MLKEM_Q);

    for (size_t i = 0; i < MLKEM_REGISTERS; i++) {
        __m256i even = _mm256_setzero_si256();
        __m256i odd = _mm256_setzero_si256();

        // One instruction multiplies the numbers of two registers and adds
        // the products of each pair, which is one half of a product of
        // pairs, in 32 bits.
        for (size_t k = 0; k < MLKEM_K; k++) {
            const __m256i x = mlkem_load_avx2(&a[k], i);

            even = _mm256_add_epi32(
                even, _mm256_madd_epi16(x, mlkem_load_avx2(&b[k].straight, i)));
            odd = _mm256_add_epi32(odd,
                                   _mm256_madd_epi16(x, mlkem_load_avx2(&b[k].crossed, i)));
        }
        // mlkem_montgomery for the eight sums of each kind. The multiple of
        // q that is taken off a sum is computed from its low half, and
        // leaves the result in its high half.
        even = _mm256_sub_epi32(even, _mm256_madd_epi16(_mm256_mullo_epi16(even, qinv), q));
        odd = _mm256_sub_epi32(odd, _mm256_madd_epi16(_mm256_mullo_epi16(odd, qinv), q));
        mlkem_store_avx2(out, i, _mm256_blend_epi16(_mm256_srai_epi32(even, 16), odd, 0xaa));
    }
}

// The sixteen numbers of 12 bits that 24 bytes hold. The register has the
// first 16 of the bytes in its low half and the last 16 in its high half,
// so that each half holds the 12 bytes of its eight numbers, at its start
// and at its end.
MLKEM_AVX2 __m256i mlkem_unpack12_avx2(__m256i bytes)
{
    // The two bytes that each number lies in: its low 12 bits for the
    // first of two numbers, its high 12 bits for the second.
    const __m256i pairs =
        _mm256_setr_epi8(0,  1,  1,  2,  3,  4,  4,  5,  6,  7,  7,  8,  9,  10, 10, 11,
                         4,  5,  5,  6,  7,  8,  8,  9,  10, 11, 11, 12, 13, 14, 14, 15);
    // A product with 16 moves the low 12 bits to the top, and the shift
    // that follows brings either kind down.
    const __m256i top = _mm256_set1_epi32(16 | 1 << 16);

    return _mm256_srli_epi16(_mm256_mullo_epi16(_mm256_shuffle_epi8(bytes, pairs), top), 4);
}

[[gnu::target("avx2,bmi,bmi2")]]
static bool mlkem_decode12_avx2(struct mlkem_poly *f, const uint8_t in[static MLKEM_T_BYTES])
{
    const __m256i q = _mm256_set1_epi16(MLKEM_Q);
    __m256i below = _mm256_set1_epi16(-1);

    for (size_t i = 0; i < MLKEM_REGISTERS; i++) {
        const uint8_t *bytes = in + 24 * i;
        const __m256i x = mlkem_unpack12_avx2(
            _mm256_inserti128_si256(
                _mm256_castsi128_si256(_mm_loadu_si128((const __m128i *)bytes)),
                _mm_loadu_si128((const __m128i *)(bytes + 8)), 1));
        const __m256i over = _mm256_sub_epi16(x, q);
        const __m256i mask = _mm256_srai_epi16(over, 15);

        below = _mm256_and_si256(below, mask);
        mlkem_store_avx2(f, i, _mm256_add_epi16(over, _mm256_and_si256(mask, q)));
    }
    return _mm256_movemask_epi8(below) == -1;
}

[[gnu::target("avx2,bmi,bmi2")]]
static void mlkem_encode12_avx2(uint8_t out[static MLKEM_T_BYTES], const struct mlkem_poly *f)
{
    // Two numbers into 24 bits: the first, and 2^12 times the second.
    const __m256i places = _mm256_set1_epi32(1 | 1 << 28);
    // The three bytes of each 24 bits, side by side in each half of the
    // register, and then the twelve bytes of the halves side by side.
    const __m256i bytes =
        _mm256_setr_epi8(0,  1,  2,  4,  5,  6,  8,  9,  10, 12, 13, 14, -1, -1, -1, -1,
                         0,  1,  2,  4,  5,  6,  8,  9,  10, 12, 13, 14, -1, -1, -1, -1);
    const __m256i halves = _mm256_setr_epi32(0, 1, 2, 4, 5, 6, 7, 7);

    for (size_t i = 0; i < MLKEM_REGISTERS; i++) {
        __m256i x = mlkem_canonical_avx2(mlkem_load_avx2(f, i));

        x = _mm256_shuffle_epi8(_mm256_madd_epi16(x, places), bytes);
        x = _mm256_permutevar8x32_epi32(x, halves);
        _mm_storeu_si128((__m128i *)(out + 24 * i), _mm256_castsi256_si128(x));
        _mm_storel_epi64((__m128i *)(out + 24 * i + 16), _mm256_extracti128_si256(x, 1));
    }
}

[[gnu::target("avx2,bmi,bmi2")]]
static void mlkem_compress_u_avx2(uint8_t out[static MLKEM_U_BYTES], const struct mlkem_poly *f)
{
    const __m256i places = _mm256_set1_epi32(1 | 1 << 27);
    const __m256i shifts = _mm256_setr_epi32(10, 0, 10, 0, 10, 0, 10, 0);

    for (size_t i = 0; i < MLKEM_REGISTERS; i++) {
        __m256i x = mlkem_compress_avx2(mlkem_canonical_avx2(mlkem_load_avx2(f, i)), MLKEM_DU,
                                        MLKEM_COMPRESS_11);

        // Two numbers into 22 bits, and two of those into 44.
        x = _mm256_madd_epi16(x, places);
        x = _mm256_srli_epi64(_mm256_sllv_epi32(x, shifts), 10);
        // Each half of the register holds two of those. The second goes
        // behind the first: 20 of its bits into the 64 that hold the
        // first, and the other 24 into the 64 that follow.
        x = _mm256_blend_epi32(
            _mm256_or_si256(x, _mm256_slli_epi64(_mm256_bsrli_epi128(x, 8), 44)),
            _mm256_srli_epi64(x, 20), 0xcc);

        // That is 11 bytes at the start of each half, with zeros after
        // them. The first half is written with those zeros, and the second
        // behind the last bytes of the first, so that the 16 bytes that
        // are written end where the 22 do.
        const __m128i first = _mm256_castsi256_si128(x);
        const __m128i second = _mm256_extracti128_si256(x, 1);

        _mm_storeu_si128((__m128i *)(out + 22 * i), first);
        _mm_storeu_si128((__m128i *)(out + 22 * i + 6),
                         _mm_or_si128(_mm_bsrli_si128(first, 6), _mm_bslli_si128(second, 5)));
    }
}

[[gnu::target("avx2,bmi,bmi2")]]
static void mlkem_compress_v_avx2(uint8_t out[static MLKEM_V_BYTES], const struct mlkem_poly *f)
{
    const __m256i places = _mm256_set1_epi32(1 | 1 << 21);
    const __m256i shifts = _mm256_setr_epi32(22, 0, 22, 0, 22, 0, 22, 0);

    for (size_t i = 0; i < MLKEM_REGISTERS; i++) {
        __m256i x = mlkem_compress_avx2(mlkem_canonical_avx2(mlkem_load_avx2(f, i)), MLKEM_DV,
                                        MLKEM_COMPRESS_5);

        // Two numbers into 10 bits, two of those into 20, and the two of
        // those in each half of the register into 40.
        x = _mm256_madd_epi16(x, places);
        x = _mm256_srli_epi64(_mm256_sllv_epi32(x, shifts), 22);
        x = _mm256_or_si256(x, _mm256_slli_epi64(_mm256_bsrli_epi128(x, 8), 20));

        // The 5 bytes of the second half behind those of the first, and the
        // 10 written as 8 and 8 that end where they do.
        const __m128i bytes =
            _mm_or_si128(_mm_move_epi64(_mm256_castsi256_si128(x)),
                         _mm_bslli_si128(_mm256_extracti128_si256(x, 1), 5));

        _mm_storel_epi64((__m128i *)(out + 10 * i), bytes);
        _mm_storel_epi64((__m128i *)(out + 10 * i + 2), _mm_bsrli_si128(bytes, 2));
    }
}

[[gnu::target("avx2,bmi,bmi2")]]
static void mlkem_decompress_u_avx2(struct mlkem_poly *f, const uint8_t in[static MLKEM_U_BYTES])
{
    // A number of 11 bits begins at any bit of a byte and can reach into a
    // third byte, so each is taken as the four bytes that it begins in and
    // shifted down: the first four numbers of each half of the register,
    // which begin at the bits 0, 11, 22 and 33 of its 11 bytes, and the
    // last four, at the bits 44, 55, 66 and 77.
    const __m256i first =
        _mm256_setr_epi8(0,  1,  2,  3,  1,  2,  3,  4,  2,  3,  4,  5,  4,  5,  6,  7,
                         5,  6,  7,  8,  6,  7,  8,  9,  7,  8,  9,  10, 9,  10, 11, 12);
    const __m256i last =
        _mm256_setr_epi8(5,  6,  7,  8,  6,  7,  8,  9,  8,  9,  10, 11, 9,  10, 11, 12,
                         10, 11, 12, 13, 11, 12, 13, 14, 13, 14, 15, -1, 14, 15, -1, -1);
    const __m256i first_shifts = _mm256_setr_epi32(0, 3, 6, 1, 0, 3, 6, 1);
    const __m256i last_shifts = _mm256_setr_epi32(4, 7, 2, 5, 4, 7, 2, 5);
    const __m256i mask = _mm256_set1_epi32((1 << MLKEM_DU) - 1);
    const __m256i q = _mm256_set1_epi16(MLKEM_Q);

    for (size_t i = 0; i < MLKEM_REGISTERS; i++) {
        // The 22 bytes of sixteen numbers, as the 16 bytes that they begin
        // with and the 16 that they end with: the second 11 are the last
        // of their half.
        const uint8_t *bytes = in + 22 * i;
        const __m256i x = _mm256_inserti128_si256(
            _mm256_castsi128_si256(_mm_loadu_si128((const __m128i *)bytes)),
            _mm_loadu_si128((const __m128i *)(bytes + 6)), 1);
        const __m256i y = _mm256_packus_epi32(
            _mm256_and_si256(_mm256_srlv_epi32(_mm256_shuffle_epi8(x, first), first_shifts),
                             mask),
            _mm256_and_si256(_mm256_srlv_epi32(_mm256_shuffle_epi8(x, last), last_shifts),
                             mask));

        // y q / 2^11, rounded: the instruction rounds a product at its
        // bit 15, which the shift moves bit 11 to.
        mlkem_store_avx2(f, i, _mm256_mulhrs_epi16(_mm256_slli_epi16(y, 15 - MLKEM_DU), q));
    }
}

[[gnu::target("avx2,bmi,bmi2")]]
static void mlkem_decompress_v_avx2(struct mlkem_poly *f, const uint8_t in[static MLKEM_V_BYTES])
{
    // A number of 5 bits lies in the two bytes that it begins in. The
    // eight of a half of the register begin at the bits 0, 5, 2, 7, 4, 1, 6
    // and 3 of their bytes; a product moves each to the top of its 16
    // bits, and a shift brings all of them down.
    const __m256i pairs =
        _mm256_setr_epi8(0, 1, 0, 1, 1, 2, 1, 2, 2, 3, 3, 4, 3, 4, 4, 5,
                         3, 4, 3, 4, 4, 5, 4, 5, 5, 6, 6, 7, 6, 7, 7, 8);
    const __m256i top = _mm256_setr_epi16(2048, 64, 512, 16, 128, 1024, 32, 256, 2048, 64, 512,
                                          16, 128, 1024, 32, 256);
    const __m256i q = _mm256_set1_epi16(MLKEM_Q);

    for (size_t i = 0; i < MLKEM_REGISTERS; i++) {
        // The 10 bytes of sixteen numbers, as the 8 that they begin with
        // and the 8 that they end with.
        const uint8_t *bytes = in + 10 * i;
        const __m256i x = _mm256_inserti128_si256(
            _mm256_castsi128_si256(_mm_loadl_epi64((const __m128i *)bytes)),
            _mm_loadl_epi64((const __m128i *)(bytes + 2)), 1);
        const __m256i y =
            _mm256_srli_epi16(_mm256_mullo_epi16(_mm256_shuffle_epi8(x, pairs), top), 11);

        mlkem_store_avx2(f, i, _mm256_mulhrs_epi16(_mm256_slli_epi16(y, 15 - MLKEM_DV), q));
    }
}

[[gnu::target("avx2,bmi,bmi2")]]
static void mlkem_from_message_avx2(struct mlkem_poly *f,
                                    const uint8_t message[static MLKEM_SYM_BYTES])
{
    const __m256i bit = _mm256_setr_epi16(1 << 0, 1 << 1, 1 << 2, 1 << 3, 1 << 4, 1 << 5, 1 << 6,
                                          1 << 7, 1 << 8, 1 << 9, 1 << 10, 1 << 11, 1 << 12,
                                          1 << 13, 1 << 14, INT16_MIN);
    const __m256i half = _mm256_set1_epi16(MLKEM_HALF);

    for (size_t i = 0; i < MLKEM_REGISTERS; i++) {
        // Sixteen bits of the message in every lane, and of them the bit
        // of the lane.
        const __m256i bits =
            _mm256_set1_epi16((int16_t)(message[2 * i] | message[2 * i + 1] << 8));
        const __m256i set = _mm256_cmpeq_epi16(_mm256_and_si256(bits, bit), bit);

        mlkem_store_avx2(f, i, _mm256_and_si256(set, half));
    }
}

[[gnu::target("avx2,bmi,bmi2")]]
static void mlkem_to_message_avx2(uint8_t message[static MLKEM_SYM_BYTES],
                                  const struct mlkem_poly *f)
{
    const __m256i from = _mm256_set1_epi16(832);
    const __m256i to = _mm256_set1_epi16(2497);

    for (size_t i = 0; i < MLKEM_REGISTERS / 2; i++) {
        const __m256i x = mlkem_canonical_avx2(mlkem_load_avx2(f, 2 * i));
        const __m256i y = mlkem_canonical_avx2(mlkem_load_avx2(f, 2 * i + 1));
        // All ones for a coefficient between the two bounds.
        const __m256i x_set =
            _mm256_and_si256(_mm256_cmpgt_epi16(x, from), _mm256_cmpgt_epi16(to, x));
        const __m256i y_set =
            _mm256_and_si256(_mm256_cmpgt_epi16(y, from), _mm256_cmpgt_epi16(to, y));
        // A byte for each of the 32, in their order, and of every byte a
        // bit.
        const __m256i bytes =
            _mm256_permute4x64_epi64(_mm256_packs_epi16(x_set, y_set), 0xd8);

        store32_le(message + 4 * i, (uint32_t)_mm256_movemask_epi8(bytes));
    }
}

[[gnu::target("avx2,bmi,bmi2")]]
static void mlkem_noise_avx2(struct mlkem_poly *f, const uint8_t in[static MLKEM_NOISE_BYTES])
{
    const __m256i ones = _mm256_set1_epi8(0x55);
    const __m256i twos = _mm256_set1_epi8(0x33);
    const __m256i fours = _mm256_set1_epi8(0x0f);
    const __m256i three = _mm256_set1_epi8(3);

    for (size_t i = 0; i < MLKEM_NOISE_BYTES / 32; i++) {
        const __m256i bytes = _mm256_loadu_si256((const __m256i *)(in + 32 * i));
        // The sums of each two bits, in their place.
        const __m256i sums = _mm256_add_epi8(
            _mm256_and_si256(bytes, ones), _mm256_and_si256(_mm256_srli_epi16(bytes, 1), ones));
        // For each four bits: the first sum less the second, and 3 that
        // keep the difference above zero.
        const __m256i fourths =
            _mm256_sub_epi8(_mm256_add_epi8(_mm256_and_si256(sums, twos), twos),
                            _mm256_and_si256(_mm256_srli_epi16(sums, 2), twos));
        // The coefficients that the low and the high four bits of every
        // byte make, as bytes.
        const __m256i even = _mm256_sub_epi8(_mm256_and_si256(fourths, fours), three);
        const __m256i odd =
            _mm256_sub_epi8(_mm256_and_si256(_mm256_srli_epi16(fourths, 4), fours), three);
        // In turns they are in order, sixteen from each eight bytes.
        const __m256i first = _mm256_unpacklo_epi8(even, odd);
        const __m256i second = _mm256_unpackhi_epi8(even, odd);

        mlkem_store_avx2(f, 4 * i, _mm256_cvtepi8_epi16(_mm256_castsi256_si128(first)));
        mlkem_store_avx2(f, 4 * i + 1, _mm256_cvtepi8_epi16(_mm256_castsi256_si128(second)));
        mlkem_store_avx2(f, 4 * i + 2,
                         _mm256_cvtepi8_epi16(_mm256_extracti128_si256(first, 1)));
        mlkem_store_avx2(f, 4 * i + 3,
                         _mm256_cvtepi8_epi16(_mm256_extracti128_si256(second, 1)));
    }
}

// For every choice among eight lanes of 16 bits, by the bits of the index:
// where the chosen lanes begin, as bytes from the lowest of the number up.
// A shuffle by these bytes brings the chosen lanes to the front in their
// order.
static const uint64_t mlkem_lanes[256] = {
    0x0000000000000000, 0x0000000000000000, 0x0000000000000002, 0x0000000000000200,
    0x0000000000000004, 0x0000000000000400, 0x0000000000000402, 0x0000000000040200,
    0x0000000000000006, 0x0000000000000600, 0x0000000000000602, 0x0000000000060200,
    0x0000000000000604, 0x0000000000060400, 0x0000000000060402, 0x0000000006040200,
    0x0000000000000008, 0x0000000000000800, 0x0000000000000802, 0x0000000000080200,
    0x0000000000000804, 0x0000000000080400, 0x0000000000080402, 0x0000000008040200,
    0x0000000000000806, 0x0000000000080600, 0x0000000000080602, 0x0000000008060200,
    0x0000000000080604, 0x0000000008060400, 0x0000000008060402, 0x0000000806040200,
    0x000000000000000a, 0x0000000000000a00, 0x0000000000000a02, 0x00000000000a0200,
    0x0000000000000a04, 0x00000000000a0400, 0x00000000000a0402, 0x000000000a040200,
    0x0000000000000a06, 0x00000000000a0600, 0x00000000000a0602, 0x000000000a060200,
    0x00000000000a0604, 0x000000000a060400, 0x000000000a060402, 0x0000000a06040200,
    0x0000000000000a08, 0x00000000000a0800, 0x00000000000a0802, 0x000000000a080200,
    0x00000000000a0804, 0x000000000a080400, 0x000000000a080402, 0x0000000a08040200,
    0x00000000000a0806, 0x000000000a080600, 0x000000000a080602, 0x0000000a08060200,
    0x000000000a080604, 0x0000000a08060400, 0x0000000a08060402, 0x00000a0806040200,
    0x000000000000000c, 0x0000000000000c00, 0x0000000000000c02, 0x00000000000c0200,
    0x0000000000000c04, 0x00000000000c0400, 0x00000000000c0402, 0x000000000c040200,
    0x0000000000000c06, 0x00000000000c0600, 0x00000000000c0602, 0x000000000c060200,
    0x00000000000c0604, 0x000000000c060400, 0x000000000c060402, 0x0000000c06040200,
    0x0000000000000c08, 0x00000000000c0800, 0x00000000000c0802, 0x000000000c080200,
    0x00000000000c0804, 0x000000000c080400, 0x000000000c080402, 0x0000000c08040200,
    0x00000000000c0806, 0x000000000c080600, 0x000000000c080602, 0x0000000c08060200,
    0x000000000c080604, 0x0000000c08060400, 0x0000000c08060402, 0x00000c0806040200,
    0x0000000000000c0a, 0x00000000000c0a00, 0x00000000000c0a02, 0x000000000c0a0200,
    0x00000000000c0a04, 0x000000000c0a0400, 0x000000000c0a0402, 0x0000000c0a040200,
    0x00000000000c0a06, 0x000000000c0a0600, 0x000000000c0a0602, 0x0000000c0a060200,
    0x000000000c0a0604, 0x0000000c0a060400, 0x0000000c0a060402, 0x00000c0a06040200,
    0x00000000000c0a08, 0x000000000c0a0800, 0x000000000c0a0802, 0x0000000c0a080200,
    0x000000000c0a0804, 0x0000000c0a080400, 0x0000000c0a080402, 0x00000c0a08040200,
    0x000000000c0a0806, 0x0000000c0a080600, 0x0000000c0a080602, 0x00000c0a08060200,
    0x0000000c0a080604, 0x00000c0a08060400, 0x00000c0a08060402, 0x000c0a0806040200,
    0x000000000000000e, 0x0000000000000e00, 0x0000000000000e02, 0x00000000000e0200,
    0x0000000000000e04, 0x00000000000e0400, 0x00000000000e0402, 0x000000000e040200,
    0x0000000000000e06, 0x00000000000e0600, 0x00000000000e0602, 0x000000000e060200,
    0x00000000000e0604, 0x000000000e060400, 0x000000000e060402, 0x0000000e06040200,
    0x0000000000000e08, 0x00000000000e0800, 0x00000000000e0802, 0x000000000e080200,
    0x00000000000e0804, 0x000000000e080400, 0x000000000e080402, 0x0000000e08040200,
    0x00000000000e0806, 0x000000000e080600, 0x000000000e080602, 0x0000000e08060200,
    0x000000000e080604, 0x0000000e08060400, 0x0000000e08060402, 0x00000e0806040200,
    0x0000000000000e0a, 0x00000000000e0a00, 0x00000000000e0a02, 0x000000000e0a0200,
    0x00000000000e0a04, 0x000000000e0a0400, 0x000000000e0a0402, 0x0000000e0a040200,
    0x00000000000e0a06, 0x000000000e0a0600, 0x000000000e0a0602, 0x0000000e0a060200,
    0x000000000e0a0604, 0x0000000e0a060400, 0x0000000e0a060402, 0x00000e0a06040200,
    0x00000000000e0a08, 0x000000000e0a0800, 0x000000000e0a0802, 0x0000000e0a080200,
    0x000000000e0a0804, 0x0000000e0a080400, 0x0000000e0a080402, 0x00000e0a08040200,
    0x000000000e0a0806, 0x0000000e0a080600, 0x0000000e0a080602, 0x00000e0a08060200,
    0x0000000e0a080604, 0x00000e0a08060400, 0x00000e0a08060402, 0x000e0a0806040200,
    0x0000000000000e0c, 0x00000000000e0c00, 0x00000000000e0c02, 0x000000000e0c0200,
    0x00000000000e0c04, 0x000000000e0c0400, 0x000000000e0c0402, 0x0000000e0c040200,
    0x00000000000e0c06, 0x000000000e0c0600, 0x000000000e0c0602, 0x0000000e0c060200,
    0x000000000e0c0604, 0x0000000e0c060400, 0x0000000e0c060402, 0x00000e0c06040200,
    0x00000000000e0c08, 0x000000000e0c0800, 0x000000000e0c0802, 0x0000000e0c080200,
    0x000000000e0c0804, 0x0000000e0c080400, 0x0000000e0c080402, 0x00000e0c08040200,
    0x000000000e0c0806, 0x0000000e0c080600, 0x0000000e0c080602, 0x00000e0c08060200,
    0x0000000e0c080604, 0x00000e0c08060400, 0x00000e0c08060402, 0x000e0c0806040200,
    0x00000000000e0c0a, 0x000000000e0c0a00, 0x000000000e0c0a02, 0x0000000e0c0a0200,
    0x000000000e0c0a04, 0x0000000e0c0a0400, 0x0000000e0c0a0402, 0x00000e0c0a040200,
    0x000000000e0c0a06, 0x0000000e0c0a0600, 0x0000000e0c0a0602, 0x00000e0c0a060200,
    0x0000000e0c0a0604, 0x00000e0c0a060400, 0x00000e0c0a060402, 0x000e0c0a06040200,
    0x000000000e0c0a08, 0x0000000e0c0a0800, 0x0000000e0c0a0802, 0x00000e0c0a080200,
    0x0000000e0c0a0804, 0x00000e0c0a080400, 0x00000e0c0a080402, 0x000e0c0a08040200,
    0x0000000e0c0a0806, 0x00000e0c0a080600, 0x00000e0c0a080602, 0x000e0c0a08060200,
    0x00000e0c0a080604, 0x000e0c0a08060400, 0x000e0c0a08060402, 0x0e0c0a0806040200,
};

// The eight lanes of a register that `chosen` names by its bits, moved to
// the front.
MLKEM_AVX2 __m128i mlkem_front_avx2(__m128i lanes, unsigned chosen)
{
    // The table has the first byte of each lane; the second is the next.
    const __m128i first = _mm_cvtsi64_si128((long long)mlkem_lanes[chosen]);

    return _mm_shuffle_epi8(
        lanes, _mm_unpacklo_epi8(first, _mm_add_epi8(first, _mm_set1_epi8(1))));
}

[[gnu::target("avx2,bmi,bmi2")]]
static size_t mlkem_uniform_avx2(int16_t accepted[static MLKEM_CANDIDATES],
                                 const uint8_t stream[static MLKEM_STREAM_ROOM])
{
    const __m256i q = _mm256_set1_epi16(MLKEM_Q);
    size_t count = 0;

    for (size_t at = 0; at < MLKEM_STREAM_BYTES; at += 24) {
        // The 24 bytes of sixteen numbers, loaded with 8 that are left out.
        const __m256i x = mlkem_unpack12_avx2(_mm256_permute4x64_epi64(
            _mm256_loadu_si256((const __m256i *)(stream + at)), 0x94));
        const __m256i below = _mm256_cmpgt_epi16(q, x);
        // A bit for each number that is below q: the low eight in the bits
        // from 0, the high eight in those from 16.
        const unsigned bits = (unsigned)_mm256_movemask_epi8(
            _mm256_packs_epi16(below, _mm256_setzero_si256()));
        const unsigned low = bits & 0xff;
        const unsigned high = bits >> 16 & 0xff;

        // Eight lanes are written each time, and the next ones go over
        // those that were not chosen.
        _mm_storeu_si128((__m128i *)(accepted + count),
                         mlkem_front_avx2(_mm256_castsi256_si128(x), low));
        count += (size_t)__builtin_popcount(low);
        _mm_storeu_si128((__m128i *)(accepted + count),
                         mlkem_front_avx2(_mm256_extracti128_si256(x, 1), high));
        count += (size_t)__builtin_popcount(high);
    }
    return count;
}

#undef MLKEM_AVX2

#endif

// The functions of a back end.
struct mlkem_backend {
    void (*ntt)(struct mlkem_poly *f);
    void (*ntt_inverse)(struct mlkem_poly *f);
    void (*prepare)(struct mlkem_prepared *out, const struct mlkem_poly *f);
    void (*dot)(struct mlkem_poly *out, const struct mlkem_poly a[static MLKEM_K],
                const struct mlkem_prepared b[static MLKEM_K]);
    bool (*decode12)(struct mlkem_poly *f, const uint8_t in[static MLKEM_T_BYTES]);
    void (*encode12)(uint8_t out[static MLKEM_T_BYTES], const struct mlkem_poly *f);
    void (*compress_u)(uint8_t out[static MLKEM_U_BYTES], const struct mlkem_poly *f);
    void (*compress_v)(uint8_t out[static MLKEM_V_BYTES], const struct mlkem_poly *f);
    void (*decompress_u)(struct mlkem_poly *f, const uint8_t in[static MLKEM_U_BYTES]);
    void (*decompress_v)(struct mlkem_poly *f, const uint8_t in[static MLKEM_V_BYTES]);
    void (*from_message)(struct mlkem_poly *f, const uint8_t message[static MLKEM_SYM_BYTES]);
    void (*to_message)(uint8_t message[static MLKEM_SYM_BYTES], const struct mlkem_poly *f);
    void (*noise)(struct mlkem_poly *f, const uint8_t in[static MLKEM_NOISE_BYTES]);
    size_t (*uniform)(int16_t accepted[static MLKEM_CANDIDATES],
                      const uint8_t stream[static MLKEM_STREAM_ROOM]);
};

static const struct mlkem_backend mlkem_portable = {
    .ntt = mlkem_ntt_portable,
    .ntt_inverse = mlkem_ntt_inverse_portable,
    .prepare = mlkem_prepare_portable,
    .dot = mlkem_dot_portable,
    .decode12 = mlkem_decode12_portable,
    .encode12 = mlkem_encode12_portable,
    .compress_u = mlkem_compress_u_portable,
    .compress_v = mlkem_compress_v_portable,
    .decompress_u = mlkem_decompress_u_portable,
    .decompress_v = mlkem_decompress_v_portable,
    .from_message = mlkem_from_message_portable,
    .to_message = mlkem_to_message_portable,
    .noise = mlkem_noise_portable,
    .uniform = mlkem_uniform_portable,
};

#if defined(CPU_X86_64)

static const struct mlkem_backend mlkem_avx2 = {
    .ntt = mlkem_ntt_avx2,
    .ntt_inverse = mlkem_ntt_inverse_avx2,
    .prepare = mlkem_prepare_avx2,
    .dot = mlkem_dot_avx2,
    .decode12 = mlkem_decode12_avx2,
    .encode12 = mlkem_encode12_avx2,
    .compress_u = mlkem_compress_u_avx2,
    .compress_v = mlkem_compress_v_avx2,
    .decompress_u = mlkem_decompress_u_avx2,
    .decompress_v = mlkem_decompress_v_avx2,
    .from_message = mlkem_from_message_avx2,
    .to_message = mlkem_to_message_avx2,
    .noise = mlkem_noise_avx2,
    .uniform = mlkem_uniform_avx2,
};

#endif

static const struct mlkem_backend *mlkem_select(void)
{
#if defined(CPU_X86_64)
    if (cpu_features() & CPU_AVX2) {
        return &mlkem_avx2;
    }
#endif
    return &mlkem_portable;
}

static void mlkem_add(struct mlkem_poly *f, const struct mlkem_poly *g)
{
    for (size_t i = 0; i < MLKEM_N; i++) {
        f->c[i] = (int16_t)(f->c[i] + g->c[i]);
    }
}

// The input that a polynomial of the matrix is sampled from: the seed of
// the matrix and two indices.
enum : size_t { MLKEM_XOF_BYTES = MLKEM_SYM_BYTES + 2 };

// Entry (i, j) of the matrix is sampled from rho || j || i (algorithm 13,
// line 5). Its transpose has that entry at (j, i).
static void mlkem_xof_input(uint8_t input[static MLKEM_XOF_BYTES],
                            const uint8_t rho[static MLKEM_SYM_BYTES], size_t row, size_t column,
                            bool transposed)
{
    memcpy(input, rho, MLKEM_SYM_BYTES);
    input[MLKEM_SYM_BYTES] = (uint8_t)(transposed ? row : column);
    input[MLKEM_SYM_BYTES + 1] = (uint8_t)(transposed ? column : row);
}

// The streams of the sixteen polynomials of the matrix or of its
// transpose, row after row.
static void mlkem_matrix_streams(uint8_t streams[static MLKEM_K * MLKEM_K][MLKEM_STREAM_ROOM],
                                 const uint8_t rho[static MLKEM_SYM_BYTES], bool transposed)
{
    uint8_t inputs[MLKEM_K * MLKEM_K][MLKEM_XOF_BYTES];
    const uint8_t *in[MLKEM_K * MLKEM_K];
    uint8_t *out[MLKEM_K * MLKEM_K];

    for (size_t i = 0; i < MLKEM_K * MLKEM_K; i++) {
        mlkem_xof_input(inputs[i], rho, i / MLKEM_K, i % MLKEM_K, transposed);
        in[i] = inputs[i];
        out[i] = streams[i];
    }
    shake128_batch(out, MLKEM_STREAM_BYTES, in, MLKEM_XOF_BYTES, MLKEM_K * MLKEM_K);
}

// Algorithm 7 as it is written, for the stream that three blocks were not
// enough for: it is begun again and read as far as it takes.
static void mlkem_sample_ntt(struct mlkem_poly *f, const uint8_t input[static MLKEM_XOF_BYTES])
{
    struct keccak sponge;
    uint8_t block[168];
    size_t count = 0;

    shake128_init(&sponge);
    keccak_absorb(&sponge, input, MLKEM_XOF_BYTES);
    while (count < MLKEM_N) {
        keccak_squeeze(&sponge, block, sizeof block);
        for (size_t at = 0; at < sizeof block && count < MLKEM_N; at += 3) {
            const int16_t d1 = (int16_t)(block[at] | (block[at + 1] & 15) << 8);
            const int16_t d2 = (int16_t)(block[at + 1] >> 4 | block[at + 2] << 4);

            if (d1 < MLKEM_Q) {
                f->c[count++] = d1;
            }
            if (d2 < MLKEM_Q && count < MLKEM_N) {
                f->c[count++] = d2;
            }
        }
    }
}

// A row of the matrix or of its transpose from its four streams:
// coefficients in [0, q).
static void mlkem_matrix_row(struct mlkem_poly row[static MLKEM_K],
                             const uint8_t streams[static MLKEM_K][MLKEM_STREAM_ROOM],
                             const uint8_t rho[static MLKEM_SYM_BYTES], size_t index,
                             bool transposed)
{
    const struct mlkem_backend *backend = mlkem_select();

    for (size_t j = 0; j < MLKEM_K; j++) {
        int16_t accepted[MLKEM_CANDIDATES];

        if (backend->uniform(accepted, streams[j]) >= MLKEM_N) {
            memcpy(row[j].c, accepted, sizeof row[j].c);
        } else {
            uint8_t input[MLKEM_XOF_BYTES];

            mlkem_xof_input(input, rho, index, j, transposed);
            mlkem_sample_ntt(&row[j], input);
        }
    }
}

// The polynomials of the noise are sampled from PRF(seed, 0), PRF(seed, 1)
// and so on (algorithm 13, lines 8 to 15; algorithm 14, lines 9 to 17):
// `count` of them, at most nine, with coefficients of at most 2 in size.
enum : size_t { MLKEM_NOISE_MAX = 2 * MLKEM_K + 1 };

static void mlkem_noise(struct mlkem_poly *out, size_t count,
                        const uint8_t seed[static MLKEM_SYM_BYTES])
{
    const struct mlkem_backend *backend = mlkem_select();
    uint8_t inputs[MLKEM_NOISE_MAX][MLKEM_SYM_BYTES + 1];
    uint8_t outputs[MLKEM_NOISE_MAX][MLKEM_NOISE_BYTES];
    const uint8_t *in[MLKEM_NOISE_MAX];
    uint8_t *bytes[MLKEM_NOISE_MAX];

    for (size_t n = 0; n < count; n++) {
        memcpy(inputs[n], seed, MLKEM_SYM_BYTES);
        inputs[n][MLKEM_SYM_BYTES] = (uint8_t)n;
        in[n] = inputs[n];
        bytes[n] = outputs[n];
    }
    shake256_batch(bytes, MLKEM_NOISE_BYTES, in, MLKEM_SYM_BYTES + 1, count);
    for (size_t n = 0; n < count; n++) {
        backend->noise(&out[n], outputs[n]);
    }
}

// The three functions of K-PKE below are kept out of the functions that
// call them, so that the memory that one of them worked in is given back
// before the next takes its own.

// Algorithm 13 from its line 2 on: the key pair of K-PKE for the seeds rho
// and sigma.
[[gnu::noinline]] static void mlkem_pke_keygen(uint8_t ek[static MLKEM_ENCAPSULATION_KEY_BYTES],
                                               uint8_t dk[static MLKEM_VECTOR_BYTES],
                                               const uint8_t rho[static MLKEM_SYM_BYTES],
                                               const uint8_t sigma[static MLKEM_SYM_BYTES])
{
    const struct mlkem_backend *backend = mlkem_select();
    uint8_t streams[MLKEM_K * MLKEM_K][MLKEM_STREAM_ROOM];
    // s followed by e.
    struct mlkem_poly noise[2 * MLKEM_K];
    struct mlkem_poly *s = noise;
    struct mlkem_poly *e = noise + MLKEM_K;
    struct mlkem_prepared prepared[MLKEM_K];
    struct mlkem_poly row[MLKEM_K];
    struct mlkem_poly t;

    mlkem_noise(noise, 2 * MLKEM_K, sigma);
    for (size_t i = 0; i < 2 * MLKEM_K; i++) {
        backend->ntt(&noise[i]);
    }
    for (size_t i = 0; i < MLKEM_K; i++) {
        backend->prepare(&prepared[i], &s[i]);
    }

    mlkem_matrix_streams(streams, rho, false);
    for (size_t i = 0; i < MLKEM_K; i++) {
        mlkem_matrix_row(row, &streams[MLKEM_K * i], rho, i, false);
        backend->dot(&t, row, prepared);
        // Below 9q in size, which a coefficient holds.
        mlkem_add(&t, &e[i]);
        backend->encode12(ek + i * MLKEM_T_BYTES, &t);
    }
    memcpy(ek + MLKEM_VECTOR_BYTES, rho, MLKEM_SYM_BYTES);
    for (size_t i = 0; i < MLKEM_K; i++) {
        backend->encode12(dk + i * MLKEM_T_BYTES, &s[i]);
    }
}

// Algorithm 14 for an encapsulation key that has been decoded into t and
// rho.
[[gnu::noinline]] static void mlkem_pke_encrypt(uint8_t c[static MLKEM_CIPHERTEXT_BYTES],
                                                const struct mlkem_poly t[static MLKEM_K],
                                                const uint8_t rho[static MLKEM_SYM_BYTES],
                                                const uint8_t message[static MLKEM_SYM_BYTES],
                                                const uint8_t r[static MLKEM_SYM_BYTES])
{
    const struct mlkem_backend *backend = mlkem_select();
    uint8_t streams[MLKEM_K * MLKEM_K][MLKEM_STREAM_ROOM];
    // y followed by e1 and e2.
    struct mlkem_poly noise[MLKEM_NOISE_MAX];
    struct mlkem_poly *y = noise;
    struct mlkem_poly *e1 = noise + MLKEM_K;
    struct mlkem_poly *e2 = noise + 2 * MLKEM_K;
    struct mlkem_prepared prepared[MLKEM_K];
    struct mlkem_poly row[MLKEM_K];
    struct mlkem_poly u;
    struct mlkem_poly v;
    struct mlkem_poly mu;

    mlkem_noise(noise, MLKEM_NOISE_MAX, r);
    for (size_t i = 0; i < MLKEM_K; i++) {
        backend->ntt(&y[i]);
        backend->prepare(&prepared[i], &y[i]);
    }

    mlkem_matrix_streams(streams, rho, true);
    for (size_t i = 0; i < MLKEM_K; i++) {
        mlkem_matrix_row(row, &streams[MLKEM_K * i], rho, i, true);
        backend->dot(&u, row, prepared);
        backend->ntt_inverse(&u);
        mlkem_add(&u, &e1[i]);
        backend->compress_u(c + i * MLKEM_U_BYTES, &u);
    }

    backend->dot(&v, t, prepared);
    backend->ntt_inverse(&v);
    mlkem_add(&v, e2);
    backend->from_message(&mu, message);
    mlkem_add(&v, &mu);
    backend->compress_v(c + MLKEM_K * MLKEM_U_BYTES, &v);
}

// Algorithm 15.
[[gnu::noinline]] static void mlkem_pke_decrypt(uint8_t message[static MLKEM_SYM_BYTES],
                                                const uint8_t dk[static MLKEM_VECTOR_BYTES],
                                                const uint8_t c[static MLKEM_CIPHERTEXT_BYTES])
{
    const struct mlkem_backend *backend = mlkem_select();
    struct mlkem_poly s[MLKEM_K];
    struct mlkem_poly u;
    struct mlkem_prepared prepared[MLKEM_K];
    struct mlkem_poly v;
    struct mlkem_poly w;

    for (size_t i = 0; i < MLKEM_K; i++) {
        backend->decompress_u(&u, c + i * MLKEM_U_BYTES);
        backend->ntt(&u);
        backend->prepare(&prepared[i], &u);
        backend->decode12(&s[i], dk + i * MLKEM_T_BYTES);
    }
    backend->dot(&w, s, prepared);
    backend->ntt_inverse(&w);

    // v - w.
    backend->decompress_v(&v, c + MLKEM_K * MLKEM_U_BYTES);
    for (size_t i = 0; i < MLKEM_N; i++) {
        w.c[i] = (int16_t)(v.c[i] - w.c[i]);
    }
    backend->to_message(message, &w);
}

// All three operations work with secrets, and what they leave behind would
// give them away: the seeds, the polynomials of a key and of the noise, a
// message, states of Keccak. No function above clears its variables. Each
// operation is instead one call, and when that call has returned, all it
// had on the stack is cleared at once, and the registers with it
// (cpu_wipe).
//
// For that the call is never inlined, and it reaches no deeper into the
// stack than is cleared. Its largest variables are those of
// mlkem_pke_encrypt under mlkem_decaps_work: the streams of a matrix, 28
// polynomials and a ciphertext. They take less than half of what is
// cleared, and all the rest is a few thousand bytes.
static_assert(MLKEM_K * MLKEM_K * MLKEM_STREAM_ROOM + 28 * sizeof(struct mlkem_poly) +
                  MLKEM_CIPHERTEXT_BYTES <=
              CPU_WIPE_STACK / 2);

// Algorithm 16.
[[gnu::noinline]] static void
mlkem_keygen_work(uint8_t ek[static MLKEM_ENCAPSULATION_KEY_BYTES],
                  uint8_t dk[static MLKEM_DECAPSULATION_KEY_BYTES],
                  const uint8_t seed[static MLKEM_SEED_BYTES])
{
    const uint8_t *d = seed;
    const uint8_t *z = seed + MLKEM_SYM_BYTES;
    uint8_t input[MLKEM_SYM_BYTES + 1];
    // rho followed by sigma.
    uint8_t seeds[2 * MLKEM_SYM_BYTES];

    // Algorithm 13, line 1: the seeds of the matrix and of the noise.
    memcpy(input, d, MLKEM_SYM_BYTES);
    input[MLKEM_SYM_BYTES] = MLKEM_K;
    sha3_512(seeds, input, sizeof input);
    mlkem_pke_keygen(ek, dk, seeds, seeds + MLKEM_SYM_BYTES);

    memcpy(dk + MLKEM_DK_EK, ek, MLKEM_ENCAPSULATION_KEY_BYTES);
    sha3_256(dk + MLKEM_DK_HASH, ek, MLKEM_ENCAPSULATION_KEY_BYTES);
    memcpy(dk + MLKEM_DK_Z, z, MLKEM_SYM_BYTES);
}

void mlkem_keygen(uint8_t ek[static MLKEM_ENCAPSULATION_KEY_BYTES],
                  uint8_t dk[static MLKEM_DECAPSULATION_KEY_BYTES],
                  const uint8_t seed[static MLKEM_SEED_BYTES])
{
    mlkem_keygen_work(ek, dk, seed);
    cpu_wipe();
}

// Algorithm 17, after the check of the key that section 7.2 asks for.
[[gnu::noinline]] static bool
mlkem_encaps_work(uint8_t ciphertext[static MLKEM_CIPHERTEXT_BYTES],
                  uint8_t secret[static MLKEM_SHARED_SECRET_BYTES],
                  const uint8_t ek[static MLKEM_ENCAPSULATION_KEY_BYTES],
                  const uint8_t random[static MLKEM_RANDOM_BYTES])
{
    const struct mlkem_backend *backend = mlkem_select();
    struct mlkem_poly t[MLKEM_K];
    // m followed by H(ek).
    uint8_t input[2 * MLKEM_SYM_BYTES];
    // K followed by r.
    uint8_t derived[2 * MLKEM_SYM_BYTES];
    bool valid = true;

    for (size_t i = 0; i < MLKEM_K; i++) {
        valid &= backend->decode12(&t[i], ek + i * MLKEM_T_BYTES);
    }
    if (!valid) {
        return false;
    }

    memcpy(input, random, MLKEM_SYM_BYTES);
    sha3_256(input + MLKEM_SYM_BYTES, ek, MLKEM_ENCAPSULATION_KEY_BYTES);
    sha3_512(derived, input, sizeof input);
    mlkem_pke_encrypt(ciphertext, t, ek + MLKEM_VECTOR_BYTES, random, derived + MLKEM_SYM_BYTES);
    memcpy(secret, derived, MLKEM_SHARED_SECRET_BYTES);
    return true;
}

bool mlkem_encaps(uint8_t ciphertext[static MLKEM_CIPHERTEXT_BYTES],
                  uint8_t secret[static MLKEM_SHARED_SECRET_BYTES],
                  const uint8_t ek[static MLKEM_ENCAPSULATION_KEY_BYTES],
                  const uint8_t random[static MLKEM_RANDOM_BYTES])
{
    const bool valid = mlkem_encaps_work(ciphertext, secret, ek, random);

    cpu_wipe();
    return valid;
}

// Algorithm 18.
[[gnu::noinline]] static void
mlkem_decaps_work(uint8_t secret[static MLKEM_SHARED_SECRET_BYTES],
                  const uint8_t dk[static MLKEM_DECAPSULATION_KEY_BYTES],
                  const uint8_t ciphertext[static MLKEM_CIPHERTEXT_BYTES])
{
    const struct mlkem_backend *backend = mlkem_select();
    const uint8_t *ek = dk + MLKEM_DK_EK;
    struct mlkem_poly t[MLKEM_K];
    // m' followed by h.
    uint8_t input[2 * MLKEM_SYM_BYTES];
    // K' followed by r'.
    uint8_t derived[2 * MLKEM_SYM_BYTES];
    uint8_t rejection[MLKEM_SHARED_SECRET_BYTES];
    uint8_t again[MLKEM_CIPHERTEXT_BYTES];
    struct keccak sponge;
    unsigned differ = 0;

    mlkem_pke_decrypt(input, dk, ciphertext);
    memcpy(input + MLKEM_SYM_BYTES, dk + MLKEM_DK_HASH, MLKEM_SYM_BYTES);
    sha3_512(derived, input, sizeof input);

    // J(z || c): the secret of a ciphertext that is not what its message
    // encrypts to.
    shake256_init(&sponge);
    keccak_absorb(&sponge, dk + MLKEM_DK_Z, MLKEM_SYM_BYTES);
    keccak_absorb(&sponge, ciphertext, MLKEM_CIPHERTEXT_BYTES);
    keccak_squeeze(&sponge, rejection, sizeof rejection);

    for (size_t i = 0; i < MLKEM_K; i++) {
        backend->decode12(&t[i], ek + i * MLKEM_T_BYTES);
    }
    mlkem_pke_encrypt(again, t, ek + MLKEM_VECTOR_BYTES, input, derived + MLKEM_SYM_BYTES);

    // The choice between the two secrets is made without a branch, since
    // which of them it is must not show.
    for (size_t i = 0; i < MLKEM_CIPHERTEXT_BYTES; i++) {
        differ |= (unsigned)(ciphertext[i] ^ again[i]);
    }
    // All ones if any byte differs.
    const uint8_t rejected = (uint8_t)(-(int)((differ + 0xff) >> 8));

    for (size_t i = 0; i < MLKEM_SHARED_SECRET_BYTES; i++) {
        secret[i] = (uint8_t)(derived[i] ^ (rejected & (derived[i] ^ rejection[i])));
    }
}

void mlkem_decaps(uint8_t secret[static MLKEM_SHARED_SECRET_BYTES],
                  const uint8_t dk[static MLKEM_DECAPSULATION_KEY_BYTES],
                  const uint8_t ciphertext[static MLKEM_CIPHERTEXT_BYTES])
{
    mlkem_decaps_work(secret, dk, ciphertext);
    cpu_wipe();
}
