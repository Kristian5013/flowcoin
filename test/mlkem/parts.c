// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Tests of the parts of mlkem.c. Nothing outside that file can call them,
// yet they have to be tested directly. The arithmetic must be right for
// every number that can reach it, and keys and ciphertexts bring it the
// few that chance has in them; a ciphertext that is rejected shows nothing
// of what was computed on the way; and the two back ends have to return
// the same numbers, which no output of the scheme tells.
//
// So this file is mlkem.c with tests after it. The three functions that
// mlkem.c offers are renamed here, to leave the names to the core that
// the other tests call.
//
// A part is tested against what FIPS 203 says it computes, written here
// with divisions and remainders, bit by bit and in the plainest order, and
// against answers of the transcription in vectors.py. The back end in use
// is also compared with the portable one, number for number.
#define mlkem_keygen mlkem_parts_keygen
#define mlkem_encaps mlkem_parts_encaps
#define mlkem_decaps mlkem_parts_decaps

#include "crypto/mlkem.c"

#include "test/check.h"
#include "test/mlkem/vectors.h"
#include "test/suites.h"

enum {
    HASH_LEN = 64,
    // The root of unity that FIPS 203 works with (section 4.3).
    ROOT = 17,
    // 2^16 modulo q.
    R = 2285,
    // Every output is followed by this many bytes that hold UNWRITTEN
    // before the call.
    GUARD = 16,
    UNWRITTEN = 0x5c,
};

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

// The residue of any integer.
static int32_t residue(int64_t a)
{
    const int64_t r = a % MLKEM_Q;

    return (int32_t)(r < 0 ? r + MLKEM_Q : r);
}

static int32_t power(int32_t base, unsigned exponent)
{
    int32_t result = 1;

    for (unsigned i = 0; i < exponent; i++) {
        result = residue((int64_t)result * base);
    }
    return result;
}

// BitRev7 of section 4.3.
static unsigned bit_rev7(unsigned i)
{
    unsigned reversed = 0;

    for (unsigned bit = 0; bit < 7; bit++) {
        reversed |= (i >> bit & 1) << (6 - bit);
    }
    return reversed;
}

// The gamma of pair i in algorithm 11.
static int32_t gamma_of(size_t i)
{
    return power(ROOT, 2 * bit_rev7((unsigned)i) + 1);
}

// Compress_d and Decompress_d as section 4.2.1 defines them: a quotient,
// rounded to the nearest integer and up from a half.
static unsigned compress_of(unsigned x, unsigned d)
{
    return (2 * (x << d) + MLKEM_Q) / (2 * MLKEM_Q) % (1u << d);
}

static unsigned decompress_of(unsigned y, unsigned d)
{
    return (2 * y * MLKEM_Q + (1u << d)) / (2u << d);
}

// Number i of the numbers of d bits that a byte string holds, in the bit
// order of algorithms 4 and 6.
static unsigned number_of(const uint8_t *bytes, size_t i, unsigned d)
{
    unsigned number = 0;

    for (unsigned bit = 0; bit < d; bit++) {
        const size_t at = i * d + bit;

        number |= (unsigned)(bytes[at / 8] >> at % 8 & 1) << bit;
    }
    return number;
}

// Algorithm 5: 256 numbers of d bits as 32 d bytes.
static void encoding_of(uint8_t *out, const unsigned numbers[static MLKEM_N], unsigned d)
{
    memset(out, 0, 32 * d);
    for (size_t i = 0; i < MLKEM_N; i++) {
        for (unsigned bit = 0; bit < d; bit++) {
            const size_t at = i * d + bit;

            out[at / 8] |= (uint8_t)((numbers[i] >> bit & 1) << at % 8);
        }
    }
}

// Polynomials for the tests. This one has numbers from low to high that
// follow from `index` alone and look random.
static void fill_range(struct mlkem_poly *f, unsigned index, int low, int high)
{
    const uint8_t in[2] = {(uint8_t)index, (uint8_t)(index >> 8)};
    uint8_t bytes[2 * MLKEM_N];

    shake128(bytes, sizeof bytes, in, sizeof in);
    for (size_t i = 0; i < MLKEM_N; i++) {
        const unsigned number = (unsigned)(bytes[2 * i] | bytes[2 * i + 1] << 8);

        f->c[i] = (int16_t)(low + (int)(number % (unsigned)(high - low + 1)));
    }
}

// Each number is one of the two, in an order that follows from `index`.
static void fill_either(struct mlkem_poly *f, unsigned index, int one, int other)
{
    fill_range(f, index, 0, 1);
    for (size_t i = 0; i < MLKEM_N; i++) {
        f->c[i] = (int16_t)(f->c[i] == 0 ? one : other);
    }
}

// The polynomials 0 to 255 of this kind hold every number of 16 bits
// once, and a polynomial has its numbers at places that change with it.
static void fill_every(struct mlkem_poly *f, unsigned index)
{
    for (unsigned i = 0; i < MLKEM_N; i++) {
        f->c[(i + 37 * index) % MLKEM_N] = (int16_t)((int)(256 * index + i) - 32768);
    }
}

// The polynomial that vectors.py makes of 512 bytes of the pattern from
// `start` on.
static void fill_from_pattern(struct mlkem_poly *f, size_t start)
{
    static uint8_t pattern[8192];

    fill_pattern(pattern, sizeof pattern);
    for (size_t i = 0; i < MLKEM_N; i++) {
        const uint8_t *two = pattern + start + 2 * i;

        f->c[i] = (int16_t)((two[0] | two[1] << 8) % MLKEM_Q);
    }
}

// The inputs of the two transforms: numbers from all of the range that
// they take, and the ends of the range alone, which the sums inside grow
// largest for.
//
// The inverse reduces its sums after three layers, and two inputs are made
// for that. Of every sixteen numbers, the eight at the even places add up
// to 7q + 1664, and so do the other eight: close to the most that such a
// sum can be before the reduction, and after it the most that there can
// be, which the four layers that remain add up to their own bound. One
// input has the numbers so, the other with the opposite sign.
enum { TRANSFORM_INPUTS = 14 };

static void fill_transform_input(struct mlkem_poly *f, unsigned index)
{
    if (index == 0) {
        fill_either(f, index, MLKEM_Q - 1, MLKEM_Q - 1);
    } else if (index == 1) {
        fill_either(f, index, 1 - MLKEM_Q, 1 - MLKEM_Q);
    } else if (index < 4) {
        for (size_t i = 0; i < MLKEM_N; i++) {
            const int number = i % 16 < 14 ? MLKEM_Q - 1 : MLKEM_Q / 2 + 7;

            f->c[i] = (int16_t)(index == 2 ? number : -number);
        }
    } else if (index < 8) {
        fill_either(f, index, 1 - MLKEM_Q, MLKEM_Q - 1);
    } else {
        fill_range(f, index, 1 - MLKEM_Q, MLKEM_Q - 1);
    }
}

static bool same_polys(const struct mlkem_poly *f, const struct mlkem_poly *g)
{
    return memcmp(f->c, g->c, sizeof f->c) == 0;
}

// Whether every number of the polynomial is at least low and at most high.
static bool within(const struct mlkem_poly *f, int low, int high)
{
    bool all = true;

    for (size_t i = 0; i < MLKEM_N; i++) {
        all &= f->c[i] >= low && f->c[i] <= high;
    }
    return all;
}

// Whether the numbers of the polynomial have the residues given.
static bool has_residues(const struct mlkem_poly *f, const int32_t residues[static MLKEM_N])
{
    bool all = true;

    for (size_t i = 0; i < MLKEM_N; i++) {
        all &= residue(f->c[i]) == residues[i];
    }
    return all;
}

// The SHAKE256 of polynomials as algorithm 5 encodes their residues with 12
// bits, which is how vectors.h gives polynomials.
static bool polys_hash_to(const struct mlkem_poly *polys, size_t count, const char *hex)
{
    uint8_t expected[HASH_LEN];
    uint8_t hash[HASH_LEN];
    struct keccak sponge;

    if (unhex(expected, sizeof expected, hex) != sizeof expected) {
        return false;
    }
    shake256_init(&sponge);
    for (size_t k = 0; k < count; k++) {
        unsigned numbers[MLKEM_N];
        uint8_t bytes[MLKEM_T_BYTES];

        for (size_t i = 0; i < MLKEM_N; i++) {
            numbers[i] = (unsigned)residue(polys[k].c[i]);
        }
        encoding_of(bytes, numbers, 12);
        keccak_absorb(&sponge, bytes, sizeof bytes);
    }
    keccak_squeeze(&sponge, hash, sizeof hash);
    return memcmp(hash, expected, sizeof hash) == 0;
}

// The constants and the tables, each against what it is said to be.
static void test_constants(void)
{
    bool zetas = true;
    bool gammas = true;

    CHECK(R == residue(1 << 16));
    CHECK((uint16_t)((unsigned)MLKEM_QINV * MLKEM_Q) == 1);
    CHECK(MLKEM_R2 == residue((int64_t)R * R));
    CHECK(MLKEM_BARRETT == ((1 << 26) + MLKEM_Q / 2) / MLKEM_Q);
    CHECK(MLKEM_HALF == (MLKEM_Q + 1) / 2);
    // 128 times the constant is R: the product with it divides by 128.
    CHECK(residue(128 * MLKEM_UNSCALE) == R);
    CHECK(residue(MLKEM_UNSCALE_ZETA) ==
          residue((int64_t)MLKEM_UNSCALE * power(ROOT, bit_rev7(1))));
    CHECK(MLKEM_UNSCALE_ZETA > -MLKEM_Q / 2 && MLKEM_UNSCALE_ZETA < MLKEM_Q / 2);
    CHECK(MLKEM_COMPRESS_11 == (1 << (16 + MLKEM_DU)) / MLKEM_Q);
    CHECK(MLKEM_COMPRESS_5 == (1 << (16 + MLKEM_DV)) / MLKEM_Q);

    // Of the numbers that have the residue, the table holds the one that
    // is nearest to zero.
    for (unsigned i = 0; i < MLKEM_N / 2; i++) {
        const int64_t zeta = power(ROOT, bit_rev7(i));
        const int64_t gamma = power(ROOT, 2 * bit_rev7(i) + 1);

        zetas &= residue(mlkem_zetas[i]) == residue(zeta * R);
        zetas &= mlkem_zetas[i] >= -(MLKEM_Q / 2) && mlkem_zetas[i] <= MLKEM_Q / 2;
        gammas &= residue(mlkem_gammas[i]) == residue(gamma * R % MLKEM_Q * R);
        gammas &= mlkem_gammas[i] >= -(MLKEM_Q / 2) && mlkem_gammas[i] <= MLKEM_Q / 2;
    }
    CHECK(zetas);
    CHECK(gammas);
    // And they are all that the tables hold.
    CHECK(COUNT(mlkem_zetas) == MLKEM_N / 2 && COUNT(mlkem_gammas) == MLKEM_N / 2);

#if defined(CPU_X86_64)
    bool lanes = true;

    for (unsigned chosen = 0; chosen < 256; chosen++) {
        uint64_t expected = 0;
        unsigned count = 0;

        for (unsigned lane = 0; lane < 8; lane++) {
            if (chosen >> lane & 1) {
                expected |= (uint64_t)(2 * lane) << 8 * count++;
            }
        }
        lanes &= mlkem_lanes[chosen] == expected;
    }
    CHECK(lanes);
    CHECK(COUNT(mlkem_lanes) == 256);
#endif
}

// The reductions, for every number that they take or enough of them, and
// the two roundings for every number.
static void test_reductions(void)
{
    // A reduction after a product takes less than 2^15 q in size.
    const int32_t most = (1 << 15) * MLKEM_Q - 1;
    size_t wrong = 0;

    for (int32_t a = -most; a <= most; a += a > -(1 << 17) && a < (1 << 17) ? 1 : 997) {
        const int16_t r = mlkem_montgomery(a);

        wrong += residue((int64_t)r * 65536) != residue(a) || r <= -MLKEM_Q || r >= MLKEM_Q;
    }
    CHECK(wrong == 0);
    for (int32_t end = -1; end <= 1; end += 2) {
        const int16_t r = mlkem_montgomery(end * most);

        CHECK(residue((int64_t)r * 65536) == residue(end * most) && r > -MLKEM_Q && r < MLKEM_Q);
    }

    for (int32_t a = INT16_MIN; a <= INT16_MAX; a++) {
        const int16_t nearest = mlkem_barrett((int16_t)a);

        wrong += residue(nearest) != residue(a) || nearest < -(MLKEM_Q / 2) ||
                 nearest > MLKEM_Q / 2;
        wrong += mlkem_canonical((int16_t)a) != residue(a);
    }
    CHECK(wrong == 0);

    // A product of any number and a number below q in size, on either
    // side.
    for (int32_t a = INT16_MIN; a <= INT16_MAX; a += 13) {
        for (int32_t b = 1 - MLKEM_Q; b < MLKEM_Q; b += 111) {
            const int16_t r = mlkem_multiply((int16_t)a, (int16_t)b);
            const int16_t turned = mlkem_multiply((int16_t)b, (int16_t)a);

            wrong += residue((int64_t)r * 65536) != residue((int64_t)a * b) || r != turned ||
                     r <= -MLKEM_Q || r >= MLKEM_Q;
        }
    }
    CHECK(wrong == 0);

    for (unsigned x = 0; x < MLKEM_Q; x++) {
        wrong += mlkem_compress((int16_t)x, MLKEM_DU, MLKEM_COMPRESS_11) !=
                 compress_of(x, MLKEM_DU);
        wrong += mlkem_compress((int16_t)x, MLKEM_DV, MLKEM_COMPRESS_5) != compress_of(x, MLKEM_DV);
    }
    for (unsigned y = 0; y < 1u << MLKEM_DU; y++) {
        wrong += (unsigned)mlkem_decompress((uint16_t)y, MLKEM_DU) != decompress_of(y, MLKEM_DU);
    }
    for (unsigned y = 0; y < 1u << MLKEM_DV; y++) {
        wrong += (unsigned)mlkem_decompress((uint16_t)y, MLKEM_DV) != decompress_of(y, MLKEM_DV);
    }
    CHECK(wrong == 0);
}

// What algorithm 9 computes (section 4.3): the pair of numbers 2i and
// 2i + 1 is the remainder of the polynomial by X^2 - gamma, for the gamma
// of the pair.
static void ntt_of(int32_t out[static MLKEM_N], const struct mlkem_poly *f)
{
    for (size_t i = 0; i < MLKEM_N / 2; i++) {
        const int64_t gamma = gamma_of(i);
        int64_t even = 0;
        int64_t odd = 0;
        // The power of X^2 that is being replaced by one of gamma.
        int64_t replaced = 1;

        for (size_t j = 0; j < MLKEM_N / 2; j++) {
            even = residue(even + f->c[2 * j] * replaced);
            odd = residue(odd + f->c[2 * j + 1] * replaced);
            replaced = residue(replaced * gamma);
        }
        out[2 * i] = (int32_t)even;
        out[2 * i + 1] = (int32_t)odd;
    }
}

// The product of two polynomials modulo X^256 + 1, term by term.
static void product_of(int32_t out[static MLKEM_N], const struct mlkem_poly *f,
                       const struct mlkem_poly *g)
{
    int64_t sums[MLKEM_N] = {};

    for (size_t i = 0; i < MLKEM_N; i++) {
        for (size_t j = 0; j < MLKEM_N; j++) {
            const int64_t term = (int64_t)f->c[i] * g->c[j];

            if (i + j < MLKEM_N) {
                sums[i + j] += term;
            } else {
                sums[i + j - MLKEM_N] -= term;
            }
        }
    }
    for (size_t i = 0; i < MLKEM_N; i++) {
        out[i] = residue(sums[i]);
    }
}

static void test_ntt(const struct mlkem_backend *backend)
{
    struct mlkem_poly f;

    for (unsigned index = 0; index < TRANSFORM_INPUTS; index++) {
        struct mlkem_poly input;
        struct mlkem_poly portable;
        int32_t expected[MLKEM_N];

        fill_transform_input(&input, index);
        ntt_of(expected, &input);
        f = input;
        backend->ntt(&f);
        CHECK(has_residues(&f, expected));
        CHECK(within(&f, 1 - 8 * MLKEM_Q, 8 * MLKEM_Q - 1));
        portable = input;
        mlkem_ntt_portable(&portable);
        CHECK(same_polys(&f, &portable));
    }

    fill_from_pattern(&f, 1000);
    backend->ntt(&f);
    CHECK(polys_hash_to(&f, 1, mlkem_parts_ntt));
}

static void test_ntt_inverse(const struct mlkem_backend *backend)
{
    struct mlkem_poly f;

    for (unsigned index = 0; index < TRANSFORM_INPUTS; index++) {
        struct mlkem_poly input;
        struct mlkem_poly portable;
        int32_t expected[MLKEM_N];
        int32_t transformed[MLKEM_N];

        // The inverse is right if the transform of what it returns is
        // what it was given.
        fill_transform_input(&input, index);
        for (size_t i = 0; i < MLKEM_N; i++) {
            expected[i] = residue(input.c[i]);
        }
        f = input;
        backend->ntt_inverse(&f);
        ntt_of(transformed, &f);
        CHECK(memcmp(transformed, expected, sizeof expected) == 0);
        CHECK(within(&f, 1 - MLKEM_Q, MLKEM_Q - 1));
        portable = input;
        mlkem_ntt_inverse_portable(&portable);
        CHECK(same_polys(&f, &portable));
    }

    fill_from_pattern(&f, 1000);
    backend->ntt_inverse(&f);
    CHECK(polys_hash_to(&f, 1, mlkem_parts_ntt_inverse));
}

// The numbers that mlkem_backend.prepare is given: any.
enum { PREPARE_INPUTS = 8 };

static void fill_prepare_input(struct mlkem_poly *f, unsigned index)
{
    if (index == 0) {
        fill_either(f, index, INT16_MAX, INT16_MAX);
    } else if (index == 1) {
        fill_either(f, index, INT16_MIN, INT16_MIN);
    } else if (index < 4) {
        fill_either(f, index, INT16_MIN, INT16_MAX);
    } else {
        fill_range(f, index, INT16_MIN, INT16_MAX);
    }
}

static void test_prepare(const struct mlkem_backend *backend)
{
    for (unsigned index = 0; index < PREPARE_INPUTS; index++) {
        struct mlkem_poly f;
        struct mlkem_prepared prepared;
        struct mlkem_prepared portable;
        int32_t straight[MLKEM_N];
        int32_t crossed[MLKEM_N];

        fill_prepare_input(&f, index);
        for (size_t i = 0; i < MLKEM_N / 2; i++) {
            const int64_t b0 = f.c[2 * i];
            const int64_t b1 = f.c[2 * i + 1];

            straight[2 * i] = residue(b0 * R);
            straight[2 * i + 1] = residue(residue(b1 * gamma_of(i)) * (int64_t)R);
            crossed[2 * i] = residue(b1 * R);
            crossed[2 * i + 1] = residue(b0 * R);
        }
        backend->prepare(&prepared, &f);
        CHECK(has_residues(&prepared.straight, straight));
        CHECK(has_residues(&prepared.crossed, crossed));
        CHECK(within(&prepared.straight, 1 - MLKEM_Q, MLKEM_Q - 1));
        CHECK(within(&prepared.crossed, 1 - MLKEM_Q, MLKEM_Q - 1));
        mlkem_prepare_portable(&portable, &f);
        CHECK(same_polys(&prepared.straight, &portable.straight));
        CHECK(same_polys(&prepared.crossed, &portable.crossed));
    }
}

// The product of two vectors with every kind of numbers that the function
// takes, as prepared ones too: all of the largest, which the sums grow
// largest for, of either sign and of both.
enum { DOT_INPUTS = 12 };

static void test_dot(const struct mlkem_backend *backend)
{
    static const int ends[2] = {1 - MLKEM_Q, MLKEM_Q - 1};
    // 1 / R modulo q.
    const int64_t r_inverse = power(R, MLKEM_Q - 2);

    for (unsigned index = 0; index < DOT_INPUTS; index++) {
        struct mlkem_poly a[MLKEM_K];
        struct mlkem_prepared b[MLKEM_K];
        struct mlkem_poly product;
        struct mlkem_poly portable;
        int32_t expected[MLKEM_N];

        for (unsigned k = 0; k < MLKEM_K; k++) {
            const unsigned part = 16 * index + 3 * k;

            if (index < 4) {
                // The sums of an even place and those of an odd one have
                // the sign of the product of the two ends.
                fill_either(&a[k], part, ends[index % 2], ends[index % 2]);
                fill_either(&b[k].straight, part + 1, ends[index / 2], ends[index / 2]);
                fill_either(&b[k].crossed, part + 2, ends[index / 2], ends[index / 2]);
            } else if (index < 8) {
                fill_either(&a[k], part, ends[0], ends[1]);
                fill_either(&b[k].straight, part + 1, ends[0], ends[1]);
                fill_either(&b[k].crossed, part + 2, ends[0], ends[1]);
            } else {
                fill_range(&a[k], part, ends[0], ends[1]);
                fill_range(&b[k].straight, part + 1, ends[0], ends[1]);
                fill_range(&b[k].crossed, part + 2, ends[0], ends[1]);
            }
        }
        for (size_t i = 0; i < MLKEM_N / 2; i++) {
            int64_t even = 0;
            int64_t odd = 0;

            for (size_t k = 0; k < MLKEM_K; k++) {
                const int64_t a0 = a[k].c[2 * i];
                const int64_t a1 = a[k].c[2 * i + 1];

                even += a0 * b[k].straight.c[2 * i] + a1 * b[k].straight.c[2 * i + 1];
                odd += a0 * b[k].crossed.c[2 * i] + a1 * b[k].crossed.c[2 * i + 1];
            }
            // The result is the sum divided by R.
            expected[2 * i] = residue(residue(even) * r_inverse);
            expected[2 * i + 1] = residue(residue(odd) * r_inverse);
        }
        backend->dot(&product, a, b);
        CHECK(has_residues(&product, expected));
        CHECK(within(&product, 1 - MLKEM_Q, MLKEM_Q - 1));
        mlkem_dot_portable(&portable, a, b);
        CHECK(same_polys(&product, &portable));
    }
}

// The transforms and the product together are a product of polynomials.
static void test_multiplication(const struct mlkem_backend *backend)
{
    struct mlkem_poly f[MLKEM_K];
    struct mlkem_poly g[MLKEM_K];
    struct mlkem_prepared prepared[MLKEM_K];
    struct mlkem_poly product;
    int32_t expected[MLKEM_N] = {};

    for (unsigned k = 0; k < MLKEM_K; k++) {
        int32_t term[MLKEM_N];

        fill_range(&f[k], 100 + k, 0, MLKEM_Q - 1);
        fill_range(&g[k], 200 + k, 1 - MLKEM_Q, MLKEM_Q - 1);
        product_of(term, &f[k], &g[k]);
        for (size_t i = 0; i < MLKEM_N; i++) {
            expected[i] = residue(expected[i] + term[i]);
        }
        // The first factor goes into the product with its residues, as
        // the polynomials of a key and of the matrix do.
        backend->ntt(&f[k]);
        for (size_t i = 0; i < MLKEM_N; i++) {
            f[k].c[i] = (int16_t)residue(f[k].c[i]);
        }
        backend->ntt(&g[k]);
        backend->prepare(&prepared[k], &g[k]);
    }
    backend->dot(&product, f, prepared);
    backend->ntt_inverse(&product);
    CHECK(has_residues(&product, expected));

    // The sum of four products of algorithm 11.
    for (unsigned k = 0; k < MLKEM_K; k++) {
        fill_from_pattern(&f[k], 1000 + 512 * k);
        fill_from_pattern(&g[k], 5000 + 512 * k);
        backend->prepare(&prepared[k], &g[k]);
    }
    backend->dot(&product, f, prepared);
    CHECK(polys_hash_to(&product, 1, mlkem_parts_product));
}

// A polynomial as bytes and back, with every number that there is.
static void test_encodings(const struct mlkem_backend *backend)
{
    size_t wrong = 0;

    for (unsigned index = 0; index < 256; index++) {
        struct mlkem_poly f;
        unsigned numbers[MLKEM_N];
        uint8_t expected[MLKEM_T_BYTES];
        uint8_t bytes[MLKEM_T_BYTES + GUARD];
        uint8_t portable[MLKEM_T_BYTES];

        // Any number is encoded as its residue.
        fill_every(&f, index);
        for (size_t i = 0; i < MLKEM_N; i++) {
            numbers[i] = (unsigned)residue(f.c[i]);
        }
        encoding_of(expected, numbers, 12);
        memset(bytes, UNWRITTEN, sizeof bytes);
        backend->encode12(bytes, &f);
        mlkem_encode12_portable(portable, &f);
        wrong += memcmp(bytes, expected, sizeof expected) != 0;
        wrong += memcmp(bytes, portable, sizeof portable) != 0;
        wrong += !all_bytes(bytes + MLKEM_T_BYTES, GUARD, UNWRITTEN);
    }
    CHECK(wrong == 0);

    // Every number of 12 bits, sixteen polynomials of them: decoded to its
    // residue, and all below q only in the polynomials that hold no other.
    for (unsigned index = 0; index < 16; index++) {
        struct mlkem_poly f;
        struct mlkem_poly portable;
        unsigned numbers[MLKEM_N];
        uint8_t bytes[MLKEM_T_BYTES];
        bool below = true;

        for (unsigned i = 0; i < MLKEM_N; i++) {
            numbers[(i + 37 * index) % MLKEM_N] = 256 * index + i;
            below &= 256 * index + i < MLKEM_Q;
        }
        encoding_of(bytes, numbers, 12);
        const bool valid = backend->decode12(&f, bytes);

        wrong += valid != below;
        wrong += mlkem_decode12_portable(&portable, bytes) != below;
        wrong += !same_polys(&f, &portable);
        for (size_t i = 0; i < MLKEM_N; i++) {
            wrong += f.c[i] != (int16_t)(numbers[i] % MLKEM_Q);
        }
    }
    CHECK(wrong == 0);

    // One number that is not below q among numbers that are, at every
    // place and with every bit of the answer that this can cost.
    for (unsigned at = 0; at < MLKEM_N; at++) {
        static const unsigned large[] = {MLKEM_Q, MLKEM_Q + 1, 4095};
        struct mlkem_poly f;
        unsigned numbers[MLKEM_N];
        uint8_t bytes[MLKEM_T_BYTES];

        for (size_t i = 0; i < MLKEM_N; i++) {
            numbers[i] = MLKEM_Q - 1 - (unsigned)i;
        }
        encoding_of(bytes, numbers, 12);
        wrong += !backend->decode12(&f, bytes);
        numbers[at] = large[at % COUNT(large)];
        encoding_of(bytes, numbers, 12);
        wrong += backend->decode12(&f, bytes);
        wrong += f.c[at] != (int16_t)(numbers[at] - MLKEM_Q);
    }
    CHECK(wrong == 0);
}

// The two parts of a ciphertext: rounded and encoded, decoded and scaled
// back, with every number that there is.
static void test_compression(const struct mlkem_backend *backend)
{
    size_t wrong = 0;

    for (unsigned index = 0; index < 256; index++) {
        struct mlkem_poly f;
        unsigned numbers[MLKEM_N];
        uint8_t expected[MLKEM_U_BYTES];
        uint8_t bytes[MLKEM_U_BYTES + GUARD];
        uint8_t portable[MLKEM_U_BYTES];

        fill_every(&f, index);
        for (size_t i = 0; i < MLKEM_N; i++) {
            numbers[i] = compress_of((unsigned)residue(f.c[i]), MLKEM_DU);
        }
        encoding_of(expected, numbers, MLKEM_DU);
        memset(bytes, UNWRITTEN, sizeof bytes);
        backend->compress_u(bytes, &f);
        mlkem_compress_u_portable(portable, &f);
        wrong += memcmp(bytes, expected, MLKEM_U_BYTES) != 0;
        wrong += memcmp(bytes, portable, MLKEM_U_BYTES) != 0;
        wrong += !all_bytes(bytes + MLKEM_U_BYTES, GUARD, UNWRITTEN);

        for (size_t i = 0; i < MLKEM_N; i++) {
            numbers[i] = compress_of((unsigned)residue(f.c[i]), MLKEM_DV);
        }
        encoding_of(expected, numbers, MLKEM_DV);
        memset(bytes, UNWRITTEN, sizeof bytes);
        backend->compress_v(bytes, &f);
        mlkem_compress_v_portable(portable, &f);
        wrong += memcmp(bytes, expected, MLKEM_V_BYTES) != 0;
        wrong += memcmp(bytes, portable, MLKEM_V_BYTES) != 0;
        wrong += !all_bytes(bytes + MLKEM_V_BYTES, GUARD, UNWRITTEN);
    }
    CHECK(wrong == 0);

    // Every number of 11 bits, and every one of 5 bits eight times.
    for (unsigned index = 0; index < 8; index++) {
        struct mlkem_poly f;
        struct mlkem_poly portable;
        unsigned numbers[MLKEM_N];
        uint8_t bytes[MLKEM_U_BYTES];
        uint8_t short_bytes[MLKEM_V_BYTES];

        for (unsigned i = 0; i < MLKEM_N; i++) {
            numbers[(i + 37 * index) % MLKEM_N] = 256 * index + i;
        }
        encoding_of(bytes, numbers, MLKEM_DU);
        backend->decompress_u(&f, bytes);
        mlkem_decompress_u_portable(&portable, bytes);
        wrong += !same_polys(&f, &portable);
        for (size_t i = 0; i < MLKEM_N; i++) {
            wrong += f.c[i] != (int16_t)decompress_of(numbers[i], MLKEM_DU);
        }

        for (unsigned i = 0; i < MLKEM_N; i++) {
            numbers[i] = (i + 5 * index + i / 32) % 32;
        }
        encoding_of(short_bytes, numbers, MLKEM_DV);
        backend->decompress_v(&f, short_bytes);
        mlkem_decompress_v_portable(&portable, short_bytes);
        wrong += !same_polys(&f, &portable);
        for (size_t i = 0; i < MLKEM_N; i++) {
            wrong += f.c[i] != (int16_t)decompress_of(numbers[i], MLKEM_DV);
        }
    }
    CHECK(wrong == 0);
}

// A message as a polynomial and back.
static void test_messages(const struct mlkem_backend *backend)
{
    size_t wrong = 0;

    for (unsigned index = 0; index < 8; index++) {
        const uint8_t in[1] = {(uint8_t)index};
        struct mlkem_poly f;
        struct mlkem_poly portable;
        uint8_t message[MLKEM_SYM_BYTES];

        shake128(message, sizeof message, in, sizeof in);
        if (index < 2) {
            memset(message, index == 0 ? 0x00 : 0xff, sizeof message);
        }
        backend->from_message(&f, message);
        mlkem_from_message_portable(&portable, message);
        wrong += !same_polys(&f, &portable);
        for (size_t i = 0; i < MLKEM_N; i++) {
            // Decompress_1 of the bit.
            wrong += f.c[i] != (int16_t)decompress_of(number_of(message, i, 1), 1);
        }
    }
    CHECK(wrong == 0);

    // Every number, which stands for its residue: Compress_1 of that. The
    // residues from 833 to 2496 are the ones that give 1.
    CHECK(compress_of(832, 1) == 0 && compress_of(833, 1) == 1);
    CHECK(compress_of(2496, 1) == 1 && compress_of(2497, 1) == 0);
    for (unsigned index = 0; index < 256; index++) {
        struct mlkem_poly f;
        unsigned numbers[MLKEM_N];
        uint8_t expected[MLKEM_SYM_BYTES];
        uint8_t message[MLKEM_SYM_BYTES + GUARD];
        uint8_t portable[MLKEM_SYM_BYTES];

        fill_every(&f, index);
        for (size_t i = 0; i < MLKEM_N; i++) {
            numbers[i] = compress_of((unsigned)residue(f.c[i]), 1);
        }
        encoding_of(expected, numbers, 1);
        memset(message, UNWRITTEN, sizeof message);
        backend->to_message(message, &f);
        mlkem_to_message_portable(portable, &f);
        wrong += memcmp(message, expected, sizeof expected) != 0;
        wrong += memcmp(message, portable, sizeof portable) != 0;
        wrong += !all_bytes(message + MLKEM_SYM_BYTES, GUARD, UNWRITTEN);
    }
    CHECK(wrong == 0);
}

// Algorithm 8 for eta = 2, bit by bit.
static void test_noise_sampling(const struct mlkem_backend *backend)
{
    size_t wrong = 0;

    for (unsigned index = 0; index < 8; index++) {
        const uint8_t in[1] = {(uint8_t)index};
        struct mlkem_poly f;
        struct mlkem_poly portable;
        uint8_t bytes[MLKEM_NOISE_BYTES];

        shake128(bytes, sizeof bytes, in, sizeof in);
        if (index < 2) {
            memset(bytes, index == 0 ? 0x00 : 0xff, sizeof bytes);
        }
        // All 16 values of four bits in a row, in both halves of a byte.
        if (index == 2) {
            for (size_t i = 0; i < sizeof bytes; i++) {
                bytes[i] = (uint8_t)(i % 16 | (i / 16 + i) % 16 << 4);
            }
        }
        backend->noise(&f, bytes);
        mlkem_noise_portable(&portable, bytes);
        wrong += !same_polys(&f, &portable);
        for (size_t i = 0; i < MLKEM_N; i++) {
            const int x = (int)(number_of(bytes, 4 * i, 1) + number_of(bytes, 4 * i + 1, 1));
            const int y = (int)(number_of(bytes, 4 * i + 2, 1) + number_of(bytes, 4 * i + 3, 1));

            wrong += f.c[i] != x - y;
        }
    }
    CHECK(wrong == 0);
}

// The loop of algorithm 7 over three blocks.
struct accepted {
    int16_t numbers[MLKEM_CANDIDATES];
    int16_t guard[GUARD];
};

static void check_uniform(const struct mlkem_backend *backend,
                          const uint8_t stream[static MLKEM_STREAM_ROOM])
{
    struct accepted accepted;
    struct accepted portable;
    int16_t expected[MLKEM_CANDIDATES];
    size_t expected_count = 0;

    for (size_t i = 0; i < MLKEM_CANDIDATES; i++) {
        const unsigned number = number_of(stream, i, 12);

        if (number < MLKEM_Q) {
            expected[expected_count++] = (int16_t)number;
        }
    }
    memset(&accepted, UNWRITTEN, sizeof accepted);
    memset(&portable, UNWRITTEN, sizeof portable);
    const size_t count = backend->uniform(accepted.numbers, stream);

    CHECK(count == expected_count);
    CHECK(mlkem_uniform_portable(portable.numbers, stream) == expected_count);
    if (count == expected_count) {
        CHECK(memcmp(accepted.numbers, expected, count * sizeof expected[0]) == 0);
        CHECK(memcmp(portable.numbers, expected, count * sizeof expected[0]) == 0);
    }
    CHECK(all_bytes((const uint8_t *)accepted.guard, sizeof accepted.guard, UNWRITTEN));
    CHECK(all_bytes((const uint8_t *)portable.guard, sizeof portable.guard, UNWRITTEN));
}

static void test_uniform(const struct mlkem_backend *backend)
{
    // The room after a stream is read by the code for AVX2, and what it
    // holds has to make no difference: once the same bytes go on, once
    // zeros, which numbers below q are made of.
    uint8_t stream[MLKEM_STREAM_ROOM];

    for (unsigned index = 0; index < 16; index++) {
        const uint8_t in[1] = {(uint8_t)index};

        shake128(stream, sizeof stream, in, sizeof in);
        check_uniform(backend, stream);
        memset(stream + MLKEM_STREAM_BYTES, 0, sizeof stream - MLKEM_STREAM_BYTES);
        check_uniform(backend, stream);
    }

    // None below q, all below q, and the numbers around q in every place of
    // the sixteen that the code for AVX2 handles at once.
    memset(stream, 0xff, sizeof stream);
    check_uniform(backend, stream);
    memset(stream, 0x00, sizeof stream);
    check_uniform(backend, stream);
    for (unsigned shift = 0; shift < 16; shift++) {
        static const unsigned around[] = {MLKEM_Q - 1, MLKEM_Q, 0, 4095, MLKEM_Q + 1, 1, 2048};
        unsigned numbers[MLKEM_N];
        uint8_t bytes[MLKEM_T_BYTES];

        for (unsigned i = 0; i < MLKEM_N; i++) {
            numbers[i] = around[(i / 16 + (i + shift) % 16 * (shift + 1)) % COUNT(around)];
        }
        encoding_of(bytes, numbers, 12);
        memset(stream, 0xff, sizeof stream);
        memcpy(stream + (shift % 2 == 0 ? 0 : MLKEM_STREAM_BYTES - sizeof bytes), bytes,
               sizeof bytes);
        check_uniform(backend, stream);
    }
}

// Algorithm 7 for a whole matrix, of which one polynomial takes a fourth
// block.
static void test_matrix(const struct mlkem_backend *backend)
{
    uint8_t rho[MLKEM_SYM_BYTES];
    uint8_t streams[MLKEM_K * MLKEM_K][MLKEM_STREAM_ROOM];
    struct mlkem_poly matrix[MLKEM_K * MLKEM_K];
    struct mlkem_poly transposed[MLKEM_K * MLKEM_K];
    size_t fourth_blocks = 0;

    CHECK(unhex(rho, sizeof rho, mlkem_parts_rho) == sizeof rho);
    mlkem_matrix_streams(streams, rho, false);
    for (size_t i = 0; i < MLKEM_K; i++) {
        mlkem_matrix_row(&matrix[MLKEM_K * i], &streams[MLKEM_K * i], rho, i, false);
    }
    for (size_t n = 0; n < MLKEM_K * MLKEM_K; n++) {
        int16_t accepted[MLKEM_CANDIDATES];
        uint8_t input[MLKEM_XOF_BYTES];
        struct mlkem_poly literal;

        fourth_blocks += backend->uniform(accepted, streams[n]) < MLKEM_N;
        CHECK(within(&matrix[n], 0, MLKEM_Q - 1));
        // The algorithm as it is written gives every polynomial, not
        // only the ones that it is called for.
        mlkem_xof_input(input, rho, n / MLKEM_K, n % MLKEM_K, false);
        mlkem_sample_ntt(&literal, input);
        CHECK(same_polys(&matrix[n], &literal));
    }
    CHECK(fourth_blocks == mlkem_parts_fourth_blocks);
    CHECK(polys_hash_to(matrix, MLKEM_K * MLKEM_K, mlkem_parts_matrix));

    mlkem_matrix_streams(streams, rho, true);
    for (size_t i = 0; i < MLKEM_K; i++) {
        mlkem_matrix_row(&transposed[MLKEM_K * i], &streams[MLKEM_K * i], rho, i, true);
    }
    for (size_t i = 0; i < MLKEM_K; i++) {
        for (size_t j = 0; j < MLKEM_K; j++) {
            CHECK(same_polys(&transposed[MLKEM_K * i + j], &matrix[MLKEM_K * j + i]));
        }
    }
}

// The polynomials of the noise from their seed.
static void test_noise(void)
{
    uint8_t sigma[MLKEM_SYM_BYTES];
    struct mlkem_poly nine[MLKEM_NOISE_MAX];
    struct mlkem_poly eight[MLKEM_NOISE_MAX - 1];

    CHECK(unhex(sigma, sizeof sigma, mlkem_parts_sigma) == sizeof sigma);
    mlkem_noise(nine, MLKEM_NOISE_MAX, sigma);
    CHECK(polys_hash_to(nine, MLKEM_NOISE_MAX, mlkem_parts_noise));
    mlkem_noise(eight, MLKEM_NOISE_MAX - 1, sigma);
    for (size_t n = 0; n < MLKEM_NOISE_MAX - 1; n++) {
        CHECK(same_polys(&eight[n], &nine[n]));
        CHECK(within(&nine[n], -2, 2));
    }
    CHECK(within(&nine[MLKEM_NOISE_MAX - 1], -2, 2));
}

// K-PKE.KeyGen writes the two keys that it is asked for and nothing after
// them: the encapsulation key, and the decryption key that the
// decapsulation key begins with.
static void test_pke_keygen(void)
{
    uint8_t seed[MLKEM_SEED_BYTES];
    uint8_t input[MLKEM_SYM_BYTES + 1];
    uint8_t seeds[2 * MLKEM_SYM_BYTES];
    uint8_t ek[MLKEM_ENCAPSULATION_KEY_BYTES];
    uint8_t dk[MLKEM_DECAPSULATION_KEY_BYTES];
    uint8_t pke_ek[MLKEM_ENCAPSULATION_KEY_BYTES + GUARD];
    uint8_t pke_dk[MLKEM_VECTOR_BYTES + GUARD];

    CHECK(unhex(seed, sizeof seed, mlkem_seed_vectors[0].seed) == sizeof seed);
    mlkem_keygen(ek, dk, seed);

    // Algorithm 13, line 1.
    memcpy(input, seed, MLKEM_SYM_BYTES);
    input[MLKEM_SYM_BYTES] = MLKEM_K;
    sha3_512(seeds, input, sizeof input);
    memset(pke_ek, UNWRITTEN, sizeof pke_ek);
    memset(pke_dk, UNWRITTEN, sizeof pke_dk);
    mlkem_pke_keygen(pke_ek, pke_dk, seeds, seeds + MLKEM_SYM_BYTES);
    CHECK_BYTES(pke_ek, ek, MLKEM_ENCAPSULATION_KEY_BYTES);
    CHECK_BYTES(pke_dk, dk, MLKEM_VECTOR_BYTES);
    CHECK(all_bytes(pke_ek + MLKEM_ENCAPSULATION_KEY_BYTES, GUARD, UNWRITTEN));
    CHECK(all_bytes(pke_dk + MLKEM_VECTOR_BYTES, GUARD, UNWRITTEN));
}

// K-PKE.Decrypt of bytes that are no ciphertext of the key. What it makes
// of them never shows in a shared secret.
static void test_decrypt(void)
{
    uint8_t seed[MLKEM_SEED_BYTES];
    uint8_t ek[MLKEM_ENCAPSULATION_KEY_BYTES];
    uint8_t dk[MLKEM_DECAPSULATION_KEY_BYTES];
    uint8_t ciphertext[MLKEM_CIPHERTEXT_BYTES];
    uint8_t expected[MLKEM_SYM_BYTES];
    uint8_t message[MLKEM_SYM_BYTES + GUARD];

    CHECK(unhex(seed, sizeof seed, mlkem_seed_vectors[0].seed) == sizeof seed);
    CHECK(unhex(expected, sizeof expected, mlkem_parts_decrypted) == sizeof expected);
    mlkem_keygen(ek, dk, seed);
    fill_pattern(ciphertext, sizeof ciphertext);
    memset(message, UNWRITTEN, sizeof message);
    mlkem_pke_decrypt(message, dk, ciphertext);
    CHECK_BYTES(message, expected, sizeof expected);
    CHECK(all_bytes(message + MLKEM_SYM_BYTES, GUARD, UNWRITTEN));
}

#if defined(__OPTIMIZE__)

// What the three operations leave on the stack before it is cleared, and
// how much of it they use. An unoptimized build is left out, as cpu.h
// says.

static uint8_t work_seed[MLKEM_SEED_BYTES];
static uint8_t work_random[MLKEM_RANDOM_BYTES];
static uint8_t work_ek[MLKEM_ENCAPSULATION_KEY_BYTES];
static uint8_t work_dk[MLKEM_DECAPSULATION_KEY_BYTES];
static uint8_t work_ciphertext[MLKEM_CIPHERTEXT_BYTES];
static uint8_t work_secret[MLKEM_SHARED_SECRET_BYTES];

static void work_of_keygen(void *)
{
    mlkem_keygen_work(work_ek, work_dk, work_seed);
}

static void work_of_encaps(void *argument)
{
    bool *valid = argument;

    *valid = mlkem_encaps_work(work_ciphertext, work_secret, work_ek, work_random);
}

static void work_of_decaps(void *)
{
    mlkem_decaps_work(work_secret, work_dk, work_ciphertext);
}

// The work has to stay within the stack that is cleared after it, with
// room to spare. It takes less than half of that stack, and nearly half
// when it is built with the sanitizers.
//
// And it leaves secrets there, of which two are looked for, 32 bytes each.
// The same search has to find nothing after the whole operation (tests.c),
// and this is what shows that it could. Not under AddressSanitizer, which
// keeps the variables of a function in a place of its own.
static void check_work(void (*work)(void *), void *argument,
                       [[maybe_unused]] const uint8_t *one,
                       [[maybe_unused]] const uint8_t *other)
{
    const struct stack_use use = check_stack(work, argument);

    CHECK(use.len <= CPU_WIPE_STACK / 4 * 3);
#if !defined(__SANITIZE_ADDRESS__)
    CHECK(check_stack_holds(use, one, MLKEM_SYM_BYTES));
    CHECK(check_stack_holds(use, other, MLKEM_SYM_BYTES));
#endif
}

static void test_workers(void)
{
    uint8_t pattern[MLKEM_SEED_BYTES + MLKEM_RANDOM_BYTES];
    uint8_t input[MLKEM_SYM_BYTES + 1];
    uint8_t seeds[2 * MLKEM_SYM_BYTES];
    uint8_t secret[MLKEM_SHARED_SECRET_BYTES];
    bool valid = false;

    fill_pattern(pattern, sizeof pattern);
    memcpy(work_seed, pattern, sizeof work_seed);
    memcpy(work_random, pattern + sizeof work_seed, sizeof work_random);

    // Key generation: d, and the seed of the noise that comes from it
    // (algorithm 13, line 1).
    memcpy(input, work_seed, MLKEM_SYM_BYTES);
    input[MLKEM_SYM_BYTES] = MLKEM_K;
    sha3_512(seeds, input, sizeof input);
    check_work(work_of_keygen, nullptr, work_seed, seeds + MLKEM_SYM_BYTES);

    // The other two: the message, which is the random bytes, and the
    // shared secret.
    check_work(work_of_encaps, &valid, work_random, work_secret);
    CHECK(valid);
    memcpy(secret, work_secret, sizeof secret);
    check_work(work_of_decaps, nullptr, work_random, work_secret);
    CHECK_BYTES(work_secret, secret, sizeof secret);
}

#endif

void test_mlkem_parts(void)
{
    const struct mlkem_backend *backend = mlkem_select();

    // The code written for the processor is the code that runs on it.
#if defined(CPU_X86_64)
    CHECK(backend == ((cpu_features() & CPU_AVX2) != 0 ? &mlkem_avx2 : &mlkem_portable));
#else
    CHECK(backend == &mlkem_portable);
#endif
    test_constants();
    test_reductions();
    test_ntt(backend);
    test_ntt_inverse(backend);
    test_prepare(backend);
    test_dot(backend);
    test_multiplication(backend);
    test_encodings(backend);
    test_compression(backend);
    test_messages(backend);
    test_noise_sampling(backend);
    test_uniform(backend);
    test_matrix(backend);
    test_noise();
    test_pke_keygen();
    test_decrypt();
#if defined(__OPTIMIZE__)
    test_workers();
#endif
}
