// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "engine/nvfp4.h"
#include "engine/nvfp4_card.h"

#include "base/bytes.h"
#include "base/cpu.h"
#include "crypto/chachapoly.h"
#include "crypto/keccak.h"
#include "test/check.h"
#include "test/nvfp4/vectors.h"
#include "test/suites.h"

#include <assert.h>
#include <limits.h>
#include <stdbit.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// The numbers of the format.
static_assert(NVFP4_BLOCK == 16 && NVFP4_GROUP == 64 && NVFP4_LENGTH_MAX == 524288);
static_assert(NVFP4_EXPONENT_MIN == -48 && NVFP4_EXPONENT_MAX == 40 && NVFP4_SCALE_MAX == 126);
static_assert(NVFP4_KEY_BYTES == 32);

enum : size_t {
    // The elements of the largest matrix of the tests: two of the longest
    // vectors.
    ELEMENTS_MAX = 2 * NVFP4_LENGTH_MAX,
    // The most vectors that a matrix of a product has here.
    ROWS_MAX = 40,
    // An array of bytes that a function writes is followed by this many
    // that hold UNWRITTEN before the call, and an array of floats or of
    // integers by as many of those, each of them UNWRITTEN in every byte.
    GUARD = 64,
    // The bytes that a matrix or a list of floats is drawn from: five for
    // each float of the longest vector.
    STREAM_MAX = 5 * NVFP4_LENGTH_MAX,
    // The most floats of a matrix that is set against its transpose.
    TURNED_MAX = 65536,
    DIGEST_LEN = 32,
};

enum : uint8_t { UNWRITTEN = 0x5c };

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

// A matrix of the tests with the memory of its arrays.
struct slot {
    struct nvfp4 matrix;
    uint8_t elements[ELEMENTS_MAX / 2 + GUARD];
    uint8_t scales[ELEMENTS_MAX / NVFP4_BLOCK + GUARD];
};

static struct slot first;
static struct slot second;
static struct slot third;
// At a multiple of the size of any vector register, so that the float
// after the first is at none.
static alignas(64) float floats[ELEMENTS_MAX + GUARD];
static int64_t sums[ROWS_MAX * ROWS_MAX + GUARD];
static int64_t sums_again[ROWS_MAX * ROWS_MAX + GUARD];
static float product[ROWS_MAX * ROWS_MAX + GUARD];
static uint8_t stream[STREAM_MAX];
static float values_of[TURNED_MAX];
static float values_across[TURNED_MAX];

static_assert(STREAM_MAX >= 1 + 5 * (ELEMENTS_MAX / NVFP4_GROUP) + ELEMENTS_MAX / 2);

static float float_of(uint32_t bits)
{
    float value;

    memcpy(&value, &bits, sizeof value);
    return value;
}

static uint32_t bits_of(float value)
{
    uint32_t bits;

    memcpy(&bits, &value, sizeof bits);
    return bits;
}

// Gives a slot the sizes of a matrix and fills its arrays with UNWRITTEN.
static struct nvfp4 *shape(struct slot *slot, size_t rows, size_t length)
{
    assert(rows * length <= ELEMENTS_MAX);
    slot->matrix = (struct nvfp4){
        .elements = slot->elements,
        .scales = slot->scales,
        .rows = rows,
        .length = length,
    };
    memset(slot->elements, UNWRITTEN, sizeof slot->elements);
    memset(slot->scales, UNWRITTEN, sizeof slot->scales);
    return &slot->matrix;
}

// Whether nothing was written behind the arrays of a slot.
static bool guards_hold(const struct slot *slot)
{
    const size_t elements = nvfp4_elements_bytes(slot->matrix.rows, slot->matrix.length);
    const size_t scales = nvfp4_scales_bytes(slot->matrix.rows, slot->matrix.length);

    return all_bytes(slot->elements + elements, GUARD, UNWRITTEN) &&
           all_bytes(slot->scales + scales, GUARD, UNWRITTEN);
}

// nvfp4_quantize into a slot, with the checks that every result has to
// pass: it is valid, and nothing was written beside it.
static struct nvfp4 *quantize_checked(struct slot *slot, size_t rows, size_t length,
                                      const float *values)
{
    struct nvfp4 *const matrix = shape(slot, rows, length);

    matrix->exponent = NVFP4_EXPONENT_MAX + 1;
    nvfp4_quantize(matrix, values);
    CHECK(guards_hold(slot));
    CHECK(nvfp4_valid(matrix));
    return matrix;
}

// The same for nvfp4_quantize_random and for nvfp4_quantize_transposable,
// whose result is transposable as well.
static struct nvfp4 *random_checked(struct slot *slot, size_t rows, size_t length,
                                    const float *values,
                                    const uint8_t key[static NVFP4_KEY_BYTES], uint64_t number)
{
    struct nvfp4 *const matrix = shape(slot, rows, length);

    matrix->exponent = NVFP4_EXPONENT_MAX + 1;
    nvfp4_quantize_random(matrix, values, key, number);
    CHECK(guards_hold(slot));
    CHECK(nvfp4_valid(matrix));
    return matrix;
}

static struct nvfp4 *transposable_checked(struct slot *slot, size_t rows, size_t length,
                                          const float *values)
{
    struct nvfp4 *const matrix = shape(slot, rows, length);

    matrix->exponent = NVFP4_EXPONENT_MAX + 1;
    nvfp4_quantize_transposable(matrix, values);
    CHECK(guards_hold(slot));
    CHECK(nvfp4_transposable(matrix));
    return matrix;
}

// Whether two matrices are the same.
static bool same_matrix(const struct nvfp4 *a, const struct nvfp4 *b)
{
    return a->rows == b->rows && a->length == b->length && a->exponent == b->exponent &&
           memcmp(a->scales, b->scales, nvfp4_scales_bytes(a->rows, a->length)) == 0 &&
           memcmp(a->elements, b->elements, nvfp4_elements_bytes(a->rows, a->length)) == 0;
}

// The two products, with a check that they wrote what they were to and no
// more, and that the floats are those of the sums.
static void multiply_checked(int64_t *into, const struct nvfp4 *a, const struct nvfp4 *b)
{
    const size_t count = a->rows * b->rows;

    assert(count <= ROWS_MAX * ROWS_MAX);
    memset(into, UNWRITTEN, (count + GUARD) * sizeof *into);
    memset(product, UNWRITTEN, (count + GUARD) * sizeof *product);
    nvfp4_sums(into, a, b);
    nvfp4_product(product, a, b);
    CHECK(all_bytes((const uint8_t *)(into + count), GUARD * sizeof *into, UNWRITTEN));
    CHECK(all_bytes((const uint8_t *)(product + count), GUARD * sizeof *product, UNWRITTEN));

    bool same = true;
    for (size_t i = 0; i < count; i++) {
        same &= bits_of(product[i]) ==
                bits_of(nvfp4_float(into[i], a->exponent + b->exponent - 20));
    }
    CHECK(same);
}

// The bytes that the script draws its inputs from as well.
static void draw(size_t count, const char *label, uint8_t number)
{
    uint8_t input[64];
    const size_t len = strlen(label);

    assert(len < sizeof input && count <= sizeof stream);
    memcpy(input, label, len);
    input[len] = number;
    shake256(stream, count, input, len + 1);
}

// Floats as vectors.h describes them.
static void draw_floats(float *values, size_t count, uint8_t number, uint8_t low, uint8_t span,
                        uint8_t zeros)
{
    draw(5 * count, "FlowCoin nvfp4 test floats", number);
    for (size_t i = 0; i < count; i++) {
        const uint32_t r = load32_le(stream + 5 * i);
        const uint32_t bits = (r & 0x807fffff) | (low + (r >> 23 & 255) % span) << 23;

        values[i] = float_of(stream[5 * i + 4] < zeros ? bits & 0x80000000 : bits);
    }
}

// A matrix as vectors.h describes it.
static struct nvfp4 *draw_matrix(struct slot *slot, uint8_t number, size_t rows, size_t length)
{
    struct nvfp4 *const matrix = shape(slot, rows, length);
    const size_t groups = rows * length / NVFP4_GROUP;

    draw(1 + 5 * groups + rows * length / 2, "FlowCoin nvfp4 test matrix", number);
    matrix->exponent = NVFP4_EXPONENT_MIN +
                       stream[0] % (NVFP4_EXPONENT_MAX - NVFP4_EXPONENT_MIN + 1);
    for (size_t group = 0; group < groups; group++) {
        const uint8_t *const bytes = stream + 1 + 5 * group;
        const unsigned base = 1 + bytes[0] % 14u;

        for (size_t block = 0; block < 4; block++) {
            const unsigned byte = bytes[1 + block];
            unsigned scale = (base + (byte >> 7)) << 3 | (byte & 7);

            if (byte < 16) {
                scale = 0;
            } else if (base == 1 && byte < 48) {
                scale = byte & 7;
            } else if (scale > NVFP4_SCALE_MAX) {
                scale = NVFP4_SCALE_MAX;
            }
            slot->scales[4 * group + block] = (uint8_t)scale;
        }
    }
    memcpy(slot->elements, stream + 1 + 5 * groups, rows * length / 2);
    return matrix;
}

// A matrix in which every element has one code and the exponent is the
// largest. The scales are given in hex for a group or two, and are those
// of every group or of every two.
static struct nvfp4 *largest_matrix(struct slot *slot, size_t rows, size_t length, uint8_t code,
                                    const char *scales)
{
    struct nvfp4 *const matrix = shape(slot, rows, length);
    const size_t count = nvfp4_scales_bytes(rows, length);
    uint8_t given[2 * NVFP4_GROUP / NVFP4_BLOCK];
    const size_t len = unhex(given, sizeof given, scales);

    assert(len != 0 && count % len == 0);
    matrix->exponent = NVFP4_EXPONENT_MAX;
    memset(slot->elements, code | code << 4, nvfp4_elements_bytes(rows, length));
    for (size_t i = 0; i < count; i++) {
        slot->scales[i] = given[i % len];
    }
    return matrix;
}

// A scale as a multiple of 2^-9, the smallest scale, by its byte.
static uint32_t scale_units(unsigned byte)
{
    const unsigned exponent = byte >> 3;
    const unsigned mantissa = byte & 7;

    return exponent == 0 ? mantissa : (8 + mantissa) << (exponent - 1);
}

// The bits of the float integer * 2^exponent, for an integer that a float
// holds to its last bit.
static uint32_t number_bits(uint32_t integer, int exponent)
{
    assert(integer != 0 && integer < UINT32_C(1) << 24);
    return bits_of((float)integer) + ((uint32_t)exponent << 23);
}

static void check_digest(struct keccak *sponge, const char *hex)
{
    uint8_t digest[DIGEST_LEN];
    uint8_t expected[DIGEST_LEN];

    keccak_squeeze(sponge, digest, sizeof digest);
    CHECK(unhex(expected, sizeof expected, hex) == sizeof expected);
    CHECK_BYTES(digest, expected, sizeof digest);
}

// The digests that vectors.h gives: of bytes, of floats as four bytes each
// and of integers as eight, the lowest byte first.
static void check_bytes_digest(const uint8_t *bytes, size_t len, const char *hex)
{
    struct keccak sponge;

    shake256_init(&sponge);
    keccak_absorb(&sponge, bytes, len);
    check_digest(&sponge, hex);
}

static void check_floats_digest(const float *values, size_t count, const char *hex)
{
    struct keccak sponge;

    shake256_init(&sponge);
    for (size_t i = 0; i < count; i++) {
        uint8_t bytes[4];

        store32_le(bytes, bits_of(values[i]));
        keccak_absorb(&sponge, bytes, sizeof bytes);
    }
    check_digest(&sponge, hex);
}

static void check_sums_digest(const int64_t *values, size_t count, const char *hex)
{
    struct keccak sponge;

    shake256_init(&sponge);
    for (size_t i = 0; i < count; i++) {
        uint8_t bytes[8];

        store64_le(bytes, (uint64_t)values[i]);
        keccak_absorb(&sponge, bytes, sizeof bytes);
    }
    check_digest(&sponge, hex);
}

// Floats that lie on the lines of the rounding, and beyond the limits of
// the format: each case names what it is about.
static void test_made(void)
{
    for (size_t c = 0; c < COUNT(nvfp4_made); c++) {
        const struct nvfp4_made *const made = &nvfp4_made[c];
        const size_t count = made->rows * made->length;
        uint8_t expected[1024];

        for (size_t i = 0; i < count; i++) {
            floats[i] = float_of(made->floats[i]);
        }
        const struct nvfp4 *const matrix =
            quantize_checked(&first, made->rows, made->length, floats);

        CHECK(matrix->exponent == made->exponent);
        CHECK(unhex(expected, sizeof expected, made->scales) == count / NVFP4_BLOCK);
        CHECK_BYTES(first.scales, expected, count / NVFP4_BLOCK);
        CHECK(unhex(expected, sizeof expected, made->elements) == count / 2);
        CHECK_BYTES(first.elements, expected, count / 2);
    }
}

// Whether the second slot holds the matrix of the first with every element
// that is not zero under the other sign.
static bool negated(void)
{
    const size_t elements = nvfp4_elements_bytes(first.matrix.rows, first.matrix.length);
    const size_t scales = nvfp4_scales_bytes(first.matrix.rows, first.matrix.length);
    bool same = first.matrix.exponent == second.matrix.exponent &&
                memcmp(first.scales, second.scales, scales) == 0;

    for (size_t i = 0; i < elements; i++) {
        const uint8_t byte = first.elements[i];
        const uint8_t low = byte & 7 ? (byte ^ 8) & 15 : byte & 15;
        const uint8_t high = byte >> 4 & 7 ? (byte >> 4) ^ 8 : byte >> 4;

        same &= second.elements[i] == (low | high << 4);
    }
    return same;
}

// Floats of every size by the thousand. The model gives the bytes; what a
// matrix has to do when its floats change sign or are doubled follows from
// the definition alone.
static void test_drawn(void)
{
    for (size_t c = 0; c < COUNT(nvfp4_drawn); c++) {
        const struct nvfp4_drawn *const drawn = &nvfp4_drawn[c];
        const size_t count = drawn->rows * drawn->length;
        // Every second case has its floats at an address that is no
        // multiple of the size of a vector register.
        float *const values = floats + c % 2;

        draw_floats(values, count, drawn->number, drawn->low, drawn->span, drawn->zeros);
        const struct nvfp4 *const matrix =
            quantize_checked(&first, drawn->rows, drawn->length, values);

        CHECK(matrix->exponent == drawn->exponent);
        check_bytes_digest(first.scales, count / NVFP4_BLOCK, drawn->scales);
        check_bytes_digest(first.elements, count / 2, drawn->elements);

        // The other sign: the same matrix but for the signs of its
        // elements.
        for (size_t i = 0; i < count; i++) {
            values[i] = float_of(bits_of(values[i]) ^ 0x80000000);
        }
        quantize_checked(&second, drawn->rows, drawn->length, values);
        CHECK(negated());

        // Twice the floats: the same bytes under the next exponent, where
        // the exponent is not held by a limit and no float is too small
        // to double exactly.
        if (drawn->low == 0 || matrix->exponent == NVFP4_EXPONENT_MIN ||
            matrix->exponent >= NVFP4_EXPONENT_MAX - 1) {
            continue;
        }
        for (size_t i = 0; i < count; i++) {
            const uint32_t bits = bits_of(values[i]);

            values[i] = float_of((bits & 0x7fffffff) != 0 ? bits + 0x00800000 : bits);
        }
        quantize_checked(&second, drawn->rows, drawn->length, values);
        second.matrix.exponent--;
        CHECK(negated());
    }
}

// The floats that vectors.h describes as lying on the lines of the
// rounding. Each function writes one of the three matrices and returns the
// number of its floats.
typedef size_t sweep_function(float *values, int exponent);

// The group that gives a matrix its exponent.
static size_t sweep_begin(float *values, int exponent)
{
    memset(values, 0, NVFP4_GROUP * sizeof *values);
    values[0] = float_of(number_bits(6 * 448, exponent));
    return NVFP4_GROUP;
}

static size_t sweep_scales(float *values, int exponent)
{
    size_t count = sweep_begin(values, exponent);

    for (unsigned byte = 0; byte < NVFP4_SCALE_MAX; byte++) {
        // Six times the middle between two scales is three times their sum.
        const uint32_t middle =
            number_bits(3 * (scale_units(byte) + scale_units(byte + 1)), exponent - 9);

        memset(values + count, 0, NVFP4_GROUP * sizeof *values);
        for (uint32_t near = 0; near < 3; near++) {
            values[count + NVFP4_BLOCK * near] = float_of(middle + near - 1);
        }
        count += NVFP4_GROUP;
    }
    return count;
}

static size_t sweep_elements(float *values, int exponent)
{
    static const uint32_t quarters[] = {1, 3, 5, 7, 10, 14, 20};
    size_t count = sweep_begin(values, exponent);

    for (unsigned byte = 1; byte <= NVFP4_SCALE_MAX; byte++) {
        const uint32_t units = scale_units(byte);
        uint32_t others[NVFP4_GROUP - NVFP4_GROUP / NVFP4_BLOCK] = {0};
        size_t made = 0;

        for (size_t q = 0; q < COUNT(quarters); q++) {
            for (uint32_t near = 0; near < 3; near++) {
                // A quarter of the scale is its units times 2^-11.
                const uint32_t bits = number_bits(quarters[q] * units, exponent - 11) + near - 1;

                others[made++] = bits;
                others[made++] = bits | 0x80000000;
            }
        }
        for (size_t block = 0; block < NVFP4_GROUP / NVFP4_BLOCK; block++) {
            values[count++] = float_of(number_bits(6 * units, exponent - 9));
            for (size_t i = 0; i < NVFP4_BLOCK - 1; i++) {
                values[count++] = float_of(others[(NVFP4_BLOCK - 1) * block + i]);
            }
        }
    }
    return count;
}

static size_t sweep_groups(float *values, int exponent)
{
    size_t count = sweep_begin(values, exponent);
    size_t number = 0;

    for (unsigned high = 2; high < 16; high++) {
        for (unsigned byte = 1; byte < high << 3; byte++) {
            const size_t one = number % 4;
            const size_t other = (one + 1 + number / 4 % 3) % 4;
            float *const group = values + count;

            memset(group, 0, NVFP4_GROUP * sizeof *group);
            group[NVFP4_BLOCK * one] =
                float_of(number_bits(6 * scale_units(high << 3 | 5), exponent - 9));
            for (uint32_t k = 1; k <= NVFP4_BLOCK; k++) {
                // A sixteenth of six times a scale is six of its units
                // times 2^-13.
                const uint32_t bits = number_bits(6 * scale_units(byte) * k, exponent - 13);

                group[NVFP4_BLOCK * other + k % NVFP4_BLOCK] = float_of(bits | (k % 2) << 31);
            }
            count += NVFP4_GROUP;
            number++;
        }
    }
    return count;
}

// Floats on every line of the rounding, to either side of it and on it:
// between every two scales, between every two elements under every scale,
// and with scales that a group brings together.
static void test_swept(void)
{
    static sweep_function *const sweeps[] = {sweep_scales, sweep_elements, sweep_groups};

    static_assert(COUNT(sweeps) == COUNT(nvfp4_swept));
    for (int exponent = NVFP4_EXPONENT_MIN; exponent <= NVFP4_EXPONENT_MAX; exponent++) {
        for (size_t s = 0; s < COUNT(sweeps); s++) {
            const size_t count = sweeps[s](floats, exponent);
            const struct nvfp4 *const matrix = quantize_checked(&first, 1, count, floats);

            CHECK(matrix->exponent == exponent);
            check_bytes_digest(first.scales, count / NVFP4_BLOCK, nvfp4_swept[s].scales);
            check_bytes_digest(first.elements, count / 2, nvfp4_swept[s].elements);
        }
    }

    // The exponent of a matrix, at every exponent and beyond the limits.
    struct keccak sponge;

    shake256_init(&sponge);
    for (int exponent = NVFP4_EXPONENT_MIN - 3; exponent <= NVFP4_EXPONENT_MAX + 3; exponent++) {
        for (uint32_t near = 0; near < 3; near++) {
            memset(floats, 0, NVFP4_GROUP * sizeof *floats);
            floats[0] = float_of(number_bits(6 * 448, exponent) + near - 1);
            const struct nvfp4 *const matrix = quantize_checked(&first, 1, NVFP4_GROUP, floats);
            const uint8_t above = (uint8_t)(matrix->exponent - NVFP4_EXPONENT_MIN);

            keccak_absorb(&sponge, &above, 1);
            keccak_absorb(&sponge, first.scales, NVFP4_GROUP / NVFP4_BLOCK);
            keccak_absorb(&sponge, first.elements, NVFP4_GROUP / 2);
        }
    }
    check_digest(&sponge, nvfp4_swept_exponents);
}

// Random rounding of floats that were placed by hand: on the lines that the
// numbers r of their places draw and right above them, with an r that is
// zero, one and the largest there is, and beyond the limits of the format.
static void test_random_made(void)
{
    for (size_t c = 0; c < COUNT(nvfp4_random_made); c++) {
        const struct nvfp4_random_made *const made = &nvfp4_random_made[c];
        const size_t count = made->rows * made->length;
        uint8_t key[NVFP4_KEY_BYTES];
        uint8_t expected[1024];

        CHECK(unhex(key, sizeof key, made->key) == sizeof key);
        for (size_t i = 0; i < count; i++) {
            floats[i] = float_of(made->floats[i]);
        }
        const struct nvfp4 *const matrix =
            random_checked(&first, made->rows, made->length, floats, key, made->number);

        CHECK(matrix->exponent == made->exponent);
        CHECK(unhex(expected, sizeof expected, made->scales) == count / NVFP4_BLOCK);
        CHECK_BYTES(first.scales, expected, count / NVFP4_BLOCK);
        CHECK(unhex(expected, sizeof expected, made->elements) == count / 2);
        CHECK_BYTES(first.elements, expected, count / 2);
    }
}

// Floats of every size under two keys and several numbers: the bytes of the
// model, and what follows from the definition alone.
static void test_random_drawn(void)
{
    for (size_t c = 0; c < COUNT(nvfp4_random_drawn); c++) {
        const struct nvfp4_random_drawn *const drawn = &nvfp4_random_drawn[c];
        const size_t count = drawn->rows * drawn->length;
        float *const values = floats + c % 2;
        uint8_t key[NVFP4_KEY_BYTES];

        CHECK(unhex(key, sizeof key, drawn->key) == sizeof key);
        draw_floats(values, count, drawn->floats, drawn->low, drawn->span, drawn->zeros);
        const struct nvfp4 *const matrix =
            random_checked(&first, drawn->rows, drawn->length, values, key, drawn->number);

        CHECK(matrix->exponent == drawn->exponent);
        check_bytes_digest(first.scales, count / NVFP4_BLOCK, drawn->scales);
        check_bytes_digest(first.elements, count / 2, drawn->elements);

        // The other sign: the numbers r are those of the places, so the
        // matrix is the same but for the signs of its elements.
        for (size_t i = 0; i < count; i++) {
            values[i] = float_of(bits_of(values[i]) ^ 0x80000000);
        }
        random_checked(&second, drawn->rows, drawn->length, values, key, drawn->number);
        CHECK(negated());

        // Twice the floats: the same bytes under the next exponent, as for
        // the nearest matrix.
        if (drawn->low == 0 || matrix->exponent == NVFP4_EXPONENT_MIN ||
            matrix->exponent >= NVFP4_EXPONENT_MAX - 1) {
            continue;
        }
        for (size_t i = 0; i < count; i++) {
            const uint32_t bits = bits_of(values[i]);

            values[i] = float_of((bits & 0x7fffffff) != 0 ? bits + 0x00800000 : bits);
        }
        random_checked(&second, drawn->rows, drawn->length, values, key, drawn->number);
        second.matrix.exponent--;
        CHECK(negated());
    }

    // Every bit of the key and of the number counts: with one of them
    // turned over the elements are others, under the scales that the floats
    // have with any key. So do two vectors of the same floats differ.
    uint8_t key[NVFP4_KEY_BYTES];
    bool others = true;

    fill_pattern(key, sizeof key);
    draw_floats(floats, NVFP4_GROUP, 30, 124, 4, 0);
    memcpy(floats + NVFP4_GROUP, floats, NVFP4_GROUP * sizeof *floats);
    random_checked(&first, 1, NVFP4_GROUP, floats, key, 5);
    for (size_t bit = 0; bit < 8 * sizeof key + 64; bit++) {
        uint64_t number = 5;

        if (bit < 8 * sizeof key) {
            key[bit / 8] ^= (uint8_t)(1 << bit % 8);
        } else {
            number ^= UINT64_C(1) << (bit - 8 * sizeof key);
        }
        random_checked(&second, 1, NVFP4_GROUP, floats, key, number);
        others &= memcmp(first.scales, second.scales, NVFP4_GROUP / NVFP4_BLOCK) == 0 &&
                  memcmp(first.elements, second.elements, NVFP4_GROUP / 2) != 0;
        if (bit < 8 * sizeof key) {
            key[bit / 8] ^= (uint8_t)(1 << bit % 8);
        }
    }
    CHECK(others);
    random_checked(&second, 2, NVFP4_GROUP, floats, key, 5);
    CHECK(memcmp(first.elements, second.elements, NVFP4_GROUP / 2) == 0 &&
          memcmp(second.elements, second.elements + NVFP4_GROUP / 2, NVFP4_GROUP / 2) != 0 &&
          memcmp(second.scales, second.scales + NVFP4_GROUP / NVFP4_BLOCK,
                 NVFP4_GROUP / NVFP4_BLOCK) == 0);
}

// The key and the number of the swept floats, as vectors.h names them, and
// the numbers r that the elements of the first vector have under them:
// nvfp4.h says where in the key stream they lie.
static const uint8_t swept_key[NVFP4_KEY_BYTES] = {
    0,  1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15,
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
};
static const uint64_t swept_number = UINT64_C(0x0807060504030201);
static uint32_t swept_r[NVFP4_GROUP * (1 + NVFP4_SCALE_MAX)];

static void sweep_r(void)
{
    static uint8_t words[4 * COUNT(swept_r)];
    uint8_t nonce[CHACHAPOLY_NONCE_BYTES] = {0};

    store64_le(nonce, swept_number);
    memset(words, 0, sizeof words);
    chacha20(words, words, sizeof words, swept_key, nonce, 0);
    for (size_t i = 0; i < COUNT(swept_r); i++) {
        swept_r[i] = load32_le(words + 4 * i) >> 8;
    }
}

// The bits of the largest float that is at most integer * 2^exponent.
static uint32_t floor_bits(uint64_t integer, int exponent)
{
    if (integer == 0) {
        return 0;
    }
    const int width = (int)stdc_bit_width(integer);
    const int dropped = width > 24 ? width - 24 : 0;

    return number_bits((uint32_t)(integer >> dropped), exponent + dropped);
}

// The bits of a float at the line that r draws between the value `low` of
// an element and the next, under a scale of so many units: the largest
// float that is not beyond the line, and with `side` the float above it.
static uint32_t line_bits(uint32_t units, int exponent, size_t low, uint32_t r, uint32_t side)
{
    static const uint64_t quarters[] = {0, 2, 4, 6, 8, 12, 16, 24};
    // The line in quarters of the scale, as a multiple of 2^-24.
    const uint64_t line = (quarters[low] << 24) + (quarters[low + 1] - quarters[low]) * r;

    // A quarter of the scale is its units times 2^-11.
    return floor_bits(line * units, exponent - 11 - 24) + side;
}

static size_t sweep_random_scales(float *values, int exponent)
{
    size_t count = sweep_begin(values, exponent);

    for (unsigned byte = 1; byte <= NVFP4_SCALE_MAX; byte++) {
        const uint32_t line = number_bits(6 * scale_units(byte), exponent - 9);

        memset(values + count, 0, NVFP4_GROUP * sizeof *values);
        for (uint32_t near = 0; near < 3; near++) {
            // The float above six times the largest scale would be beyond
            // the exponent of the matrix.
            if (near != 2 || byte != NVFP4_SCALE_MAX) {
                values[count + NVFP4_BLOCK * near] = float_of(line + near - 1);
            }
        }
        count += NVFP4_GROUP;
    }
    return count;
}

static size_t sweep_random_elements(float *values, int exponent)
{
    size_t count = sweep_begin(values, exponent);

    for (unsigned byte = 1; byte <= NVFP4_SCALE_MAX; byte++) {
        const uint32_t units = scale_units(byte);

        for (size_t block = 0; block < NVFP4_GROUP / NVFP4_BLOCK; block++) {
            values[count + NVFP4_BLOCK * block] = float_of(number_bits(6 * units, exponent - 9));
        }
        for (size_t k = 0; k < NVFP4_GROUP - NVFP4_GROUP / NVFP4_BLOCK; k++) {
            const size_t place = count + NVFP4_BLOCK * (k / (NVFP4_BLOCK - 1)) + 1 +
                                 k % (NVFP4_BLOCK - 1);
            const uint32_t bits = line_bits(units, exponent, k % 28 / 4, swept_r[place],
                                            (uint32_t)(k % 4 / 2));

            values[place] = float_of(k < 56 ? bits | (uint32_t)(k % 2) << 31 : 0);
        }
        count += NVFP4_GROUP;
    }
    return count;
}

// Floats on the lines of random rounding, to either side of them and on
// them: at six times every scale, where the scale of a block turns, and
// under every scale at the lines that the numbers r of the places draw
// between the values of an element.
static void test_random_swept(void)
{
    static sweep_function *const sweeps[] = {sweep_random_scales, sweep_random_elements};

    static_assert(COUNT(sweeps) == COUNT(nvfp4_random_swept));
    sweep_r();
    for (int exponent = NVFP4_EXPONENT_MIN; exponent <= NVFP4_EXPONENT_MAX; exponent++) {
        for (size_t s = 0; s < COUNT(sweeps); s++) {
            const size_t count = sweeps[s](floats, exponent);
            const struct nvfp4 *const matrix =
                random_checked(&first, 1, count, floats, swept_key, swept_number);

            CHECK(count == COUNT(swept_r) && matrix->exponent == exponent);
            check_bytes_digest(first.scales, count / NVFP4_BLOCK, nvfp4_random_swept[s].scales);
            check_bytes_digest(first.elements, count / 2, nvfp4_random_swept[s].elements);
        }
    }
}

// What random rounding is for: over many numbers the mean of the values
// that an element takes comes to its float. A value is at most twice the
// scale from the next, so over 16384 numbers the mean of an element strays
// by a 128th of its scale in the usual case, and by a sixteenth it does
// not: the furthest of these is a 107th away.
static void test_random_mean(void)
{
    enum : size_t { ROUNDS = 16384, BLOCKS = NVFP4_GROUP / NVFP4_BLOCK };
    static float values[NVFP4_GROUP];
    double means[NVFP4_GROUP] = {0};
    uint8_t scales[BLOCKS];
    uint8_t key[NVFP4_KEY_BYTES];
    int exponent = 0;
    bool near = true;
    bool always = true;

    fill_pattern(key, sizeof key);
    draw_floats(floats, NVFP4_GROUP, 31, 120, 6, 8);
    for (uint64_t round = 0; round < ROUNDS; round++) {
        const struct nvfp4 *const matrix = shape(&first, 1, NVFP4_GROUP);

        nvfp4_quantize_random(&first.matrix, floats, key, round);
        nvfp4_values(values, matrix);
        for (size_t i = 0; i < NVFP4_GROUP; i++) {
            means[i] += (double)values[i];
        }
        // The scales and the exponent are those of the floats, whatever
        // the number.
        if (round == 0) {
            memcpy(scales, first.scales, sizeof scales);
            exponent = matrix->exponent;
        }
        always &= matrix->exponent == exponent &&
                  memcmp(scales, first.scales, sizeof scales) == 0;
    }
    for (size_t i = 0; i < NVFP4_GROUP; i++) {
        // The scale of the element as a float: its units times 2^-9.
        const uint32_t units = scale_units(scales[i / NVFP4_BLOCK]);
        const double scale =
            units == 0 ? 0.0 : (double)float_of(number_bits(units, exponent - 9));
        const double away = means[i] / (double)ROUNDS - (double)floats[i];

        near &= away <= scale / 16 && -away <= scale / 16;
    }
    CHECK(always);
    CHECK(near);
}

// Transposable matrices of floats that were placed by hand: a float that
// gives sixteen vectors their scale, middles in other vectors than the one
// that holds the largest float, and scales that are raised by those of
// other vectors.
static void test_transposable_made(void)
{
    for (size_t c = 0; c < COUNT(nvfp4_transposable_made); c++) {
        const struct nvfp4_transposable_made *const made = &nvfp4_transposable_made[c];
        const size_t count = made->rows * made->length;

        memset(floats, 0, count * sizeof *floats);
        for (size_t p = 0; p < made->count; p++) {
            const struct nvfp4_placed *const placed = &made->places[p];

            floats[placed->row * made->length + placed->column] = float_of(placed->bits);
        }
        const struct nvfp4 *const matrix =
            transposable_checked(&first, made->rows, made->length, floats);

        CHECK(matrix->exponent == made->exponent);
        check_bytes_digest(first.scales, count / NVFP4_BLOCK, made->scales);
        check_bytes_digest(first.elements, count / 2, made->elements);
    }
}

// Drawn floats: the matrix and its transpose as the model has them, and
// what nvfp4.h says of the two.
static void test_transposable_drawn(void)
{
    for (size_t c = 0; c < COUNT(nvfp4_transposable_drawn); c++) {
        const struct nvfp4_transposable_drawn *const drawn = &nvfp4_transposable_drawn[c];
        const size_t rows = drawn->rows;
        const size_t length = drawn->length;
        const size_t count = rows * length;
        float *const values = floats + c % 2;

        assert(count <= TURNED_MAX);
        draw_floats(values, count, drawn->number, drawn->low, drawn->span, drawn->zeros);
        const struct nvfp4 *const matrix = transposable_checked(&first, rows, length, values);

        CHECK(matrix->exponent == drawn->exponent);
        check_bytes_digest(first.scales, count / NVFP4_BLOCK, drawn->scales);
        check_bytes_digest(first.elements, count / 2, drawn->elements);

        // Its transpose, which is transposable in its turn.
        struct nvfp4 *const transpose = shape(&second, length, rows);

        transpose->exponent = NVFP4_EXPONENT_MAX + 1;
        nvfp4_transpose(transpose, matrix);
        CHECK(guards_hold(&second));
        CHECK(nvfp4_transposable(transpose) && transpose->exponent == matrix->exponent);
        check_bytes_digest(second.scales, count / NVFP4_BLOCK, drawn->transpose_scales);
        check_bytes_digest(second.elements, count / 2, drawn->transpose_elements);

        // The same values the other way round.
        bool same = true;

        nvfp4_values(values_of, matrix);
        nvfp4_values(values_across, transpose);
        for (size_t i = 0; i < rows; i++) {
            for (size_t j = 0; j < length; j++) {
                same &= bits_of(values_of[i * length + j]) ==
                        bits_of(values_across[j * rows + i]);
            }
        }
        CHECK(same);

        // The transpose of the transpose is the matrix.
        struct nvfp4 *const back = shape(&third, rows, length);

        back->exponent = NVFP4_EXPONENT_MAX + 1;
        nvfp4_transpose(back, transpose);
        CHECK(guards_hold(&third) && same_matrix(back, matrix));

        // And the floats the other way round become the transpose.
        for (size_t i = 0; i < rows; i++) {
            for (size_t j = 0; j < length; j++) {
                values_across[j * rows + i] = values[i * length + j];
            }
        }
        CHECK(same_matrix(transposable_checked(&third, length, rows, values_across), transpose));
    }
}

// What is transposable and what is not.
static void test_transposable(void)
{
    enum : size_t { ROWS = 128, LENGTH = 192, BLOCKS = LENGTH / NVFP4_BLOCK };
    enum : size_t { SIXTEEN = NVFP4_BLOCK * (NVFP4_GROUP / NVFP4_BLOCK) };

    // Floats of four exponents next to each other and no zero among them:
    // every block gets a scale of the upper exponents.
    draw_floats(floats, ROWS * LENGTH, 41, 120, 4, 0);
    struct nvfp4 *const matrix = transposable_checked(&first, ROWS, LENGTH, floats);

    // The sizes: whole 64s of vectors, and no more of them than a vector of
    // the transpose may have elements. A matrix without vectors, and one
    // of vectors without elements, are transposable.
    matrix->rows = ROWS - 1;
    CHECK(!nvfp4_transposable(matrix));
    matrix->rows = ROWS - NVFP4_BLOCK;
    CHECK(!nvfp4_transposable(matrix));
    matrix->rows = ROWS - NVFP4_GROUP;
    CHECK(nvfp4_transposable(matrix));
    matrix->rows = 0;
    CHECK(nvfp4_transposable(matrix));
    matrix->length = 0;
    matrix->rows = NVFP4_LENGTH_MAX;
    CHECK(nvfp4_transposable(matrix));
    matrix->rows = NVFP4_LENGTH_MAX + NVFP4_GROUP;
    CHECK(nvfp4_valid(matrix) && !nvfp4_transposable(matrix));
    matrix->rows = ROWS;
    matrix->length = LENGTH;
    // A matrix that is not valid is not transposable.
    matrix->exponent = NVFP4_EXPONENT_MAX + 1;
    CHECK(!nvfp4_transposable(matrix));
    matrix->exponent = 0;
    CHECK(nvfp4_transposable(matrix));

    // Every vector has the scales of the first of its sixteen: another
    // scale of the same exponent at any place of any vector leaves the
    // matrix valid and not transposable.
    bool right = true;

    for (size_t row = 0; row < ROWS; row++) {
        for (size_t block = 0; block < BLOCKS; block++) {
            uint8_t *const scale = &first.scales[row * BLOCKS + block];
            const uint8_t kept = *scale;

            *scale = (kept ^ 1) > NVFP4_SCALE_MAX ? kept - 1 : kept ^ 1;
            right &= kept >> 3 != 0 && nvfp4_valid(matrix) && !nvfp4_transposable(matrix);
            *scale = kept;
        }
    }
    CHECK(right);
    CHECK(nvfp4_transposable(matrix));

    // The scales that the four sixteens of 64 vectors have for a block lie
    // as close together as those of a group. All scales of sixteen vectors
    // at once: one exponent above the others, two above, and zeros.
    struct nvfp4 *const made = shape(&second, NVFP4_GROUP, NVFP4_GROUP);

    made->exponent = 0;
    memset(second.elements, 0x21, nvfp4_elements_bytes(NVFP4_GROUP, NVFP4_GROUP));
    memset(second.scales, 0x40, nvfp4_scales_bytes(NVFP4_GROUP, NVFP4_GROUP));
    // What lies behind the matrix is not looked at: there are the scales
    // of 64 vectors that are not transposable.
    for (size_t i = 0; i < nvfp4_scales_bytes(NVFP4_GROUP, NVFP4_GROUP); i++) {
        second.scales[nvfp4_scales_bytes(NVFP4_GROUP, NVFP4_GROUP) + i] =
            (uint8_t)(8 * (1 + i / 4 % 15));
    }
    CHECK(nvfp4_transposable(made));
    for (size_t part = 0; part < NVFP4_GROUP / NVFP4_BLOCK; part++) {
        uint8_t *const sixteen = second.scales + part * SIXTEEN;

        memset(sixteen, 0x48, SIXTEEN);
        right &= nvfp4_transposable(made);
        memset(sixteen, 0x50, SIXTEEN);
        right &= nvfp4_valid(made) && !nvfp4_transposable(made);
        memset(sixteen, 0, SIXTEEN);
        right &= nvfp4_transposable(made);
        memset(sixteen, 0x40, SIXTEEN);
    }
    CHECK(right);

    // And for one block: its scale one exponent up in one sixteen and one
    // exponent down in another. The groups of every vector are as close
    // together as before; the four scales of the block are not.
    memset(second.scales, 0x48, nvfp4_scales_bytes(NVFP4_GROUP, NVFP4_GROUP));
    for (size_t block = 0; block < NVFP4_GROUP / NVFP4_BLOCK; block++) {
        for (size_t pair = 0; pair < 12; pair++) {
            const size_t up = pair / 3;
            const size_t down = (up + 1 + pair % 3) % 4;

            for (size_t row = 0; row < NVFP4_BLOCK; row++) {
                second.scales[(NVFP4_BLOCK * up + row) * 4 + block] = 0x50;
            }
            right &= nvfp4_transposable(made);
            for (size_t row = 0; row < NVFP4_BLOCK; row++) {
                second.scales[(NVFP4_BLOCK * down + row) * 4 + block] = 0x40;
            }
            right &= nvfp4_valid(made) && !nvfp4_transposable(made);
            for (size_t row = 0; row < NVFP4_GROUP; row++) {
                second.scales[row * 4 + block] = 0x48;
            }
        }
    }
    CHECK(right);
    CHECK(nvfp4_transposable(made));
}

// The values of matrices of every kind of scale.
static void test_values(void)
{
    for (size_t c = 0; c < COUNT(nvfp4_matrices); c++) {
        const struct nvfp4_matrix *const drawn = &nvfp4_matrices[c];
        const size_t count = drawn->rows * drawn->length;
        const struct nvfp4 *const matrix =
            draw_matrix(&first, drawn->number, drawn->rows, drawn->length);

        CHECK(nvfp4_valid(matrix));
        CHECK(matrix->exponent == drawn->exponent);
        memset(floats, UNWRITTEN, (count + GUARD) * sizeof *floats);
        nvfp4_values(floats, matrix);
        CHECK(all_bytes((const uint8_t *)(floats + count), GUARD * sizeof *floats, UNWRITTEN));
        check_floats_digest(floats, count, drawn->values);
    }
}

// The float of a sum: the cases of the model, and then what the processor
// makes of an integer, which rounds as nvfp4_float() is to.
static void test_float(void)
{
    for (size_t c = 0; c < COUNT(nvfp4_rounded); c++) {
        const struct nvfp4_rounded *const rounded = &nvfp4_rounded[c];

        CHECK(bits_of(nvfp4_float(rounded->sum, rounded->exponent)) == rounded->bits);
    }

    // Sums of every width, each with every exponent in turn. The processor
    // converts the integer, and a multiplication by a power of two is
    // exact where the result is neither too large nor too small.
    enum : size_t { ROUNDED = 20000 };
    bool same = true;

    draw(9 * ROUNDED, "FlowCoin nvfp4 test sums", 0);
    for (size_t i = 0; i < ROUNDED; i++) {
        const unsigned width = 1 + stream[9 * i] % 64u;
        const int64_t sum = (int64_t)(load64_le(stream + 9 * i + 1) >> (64 - width)) *
                            (i % 2 == 0 ? 1 : -1);
        const int exponent = -116 + (int)(i % 177);
        const float power = float_of((uint32_t)(exponent + 127) << 23);

        same &= bits_of(nvfp4_float(sum, exponent)) == bits_of((float)sum * power);
    }
    CHECK(same);
    // A sum of zero is the zero without a sign.
    CHECK(bits_of(nvfp4_float(0, 60)) == 0);
}

// Products of the drawn matrices: the sums and the floats of the model.
static void test_products(void)
{
    for (size_t c = 0; c < COUNT(nvfp4_multiplied); c++) {
        const struct nvfp4_multiplied *const multiplied = &nvfp4_multiplied[c];
        const struct nvfp4_matrix *const left = &nvfp4_matrices[multiplied->a];
        const struct nvfp4_matrix *const right = &nvfp4_matrices[multiplied->b];
        const struct nvfp4 *const a =
            draw_matrix(&first, left->number, left->rows, left->length);
        const struct nvfp4 *const b =
            draw_matrix(&second, right->number, right->rows, right->length);
        const size_t count = a->rows * b->rows;

        multiply_checked(sums, a, b);
        check_sums_digest(sums, count, multiplied->sums);
        check_floats_digest(product, count, multiplied->product);

        // The other way round the same sums come in the other order.
        bool same = true;
        multiply_checked(sums_again, b, a);
        for (size_t i = 0; i < a->rows; i++) {
            for (size_t j = 0; j < b->rows; j++) {
                same &= sums[i * b->rows + j] == sums_again[j * a->rows + i];
            }
        }
        CHECK(same);
    }
}

// The largest sums that there are, of either sign, and the largest that
// scales of two exponents in a group give; blocks and groups without a
// scale, which add nothing whatever their elements are.
static void test_largest(void)
{
    for (size_t c = 0; c < COUNT(nvfp4_largest); c++) {
        const struct nvfp4_largest *const largest = &nvfp4_largest[c];
        const struct nvfp4 *const a = largest_matrix(&first, largest->a_rows, largest->length,
                                                     largest->a_code, largest->a_scales);
        const struct nvfp4 *const b = largest_matrix(&second, largest->b_rows, largest->length,
                                                     largest->b_code, largest->b_scales);
        bool same = true;

        CHECK(nvfp4_valid(a) && nvfp4_valid(b));
        multiply_checked(sums, a, b);
        for (size_t i = 0; i < a->rows * b->rows; i++) {
            same &= sums[i] == largest->sum && bits_of(product[i]) == largest->product;
        }
        CHECK(same);
    }
}

// A matrix whose arrays end where their memory ends, so that a build with
// the address sanitizer sees a read or a write behind them, and begin at
// an odd address, where code that asks for aligned memory fails.
struct exact {
    struct nvfp4 matrix;
};

static struct exact exact_copy(const struct nvfp4 *matrix)
{
    const size_t elements = nvfp4_elements_bytes(matrix->rows, matrix->length);
    const size_t scales = nvfp4_scales_bytes(matrix->rows, matrix->length);
    struct exact copy = {*matrix};
    uint8_t *const elements_memory = malloc(elements + 1);
    uint8_t *const scales_memory = malloc(scales + 1);

    assert(elements_memory != nullptr && scales_memory != nullptr);
    copy.matrix.elements = elements_memory + 1;
    copy.matrix.scales = scales_memory + 1;
    memcpy(copy.matrix.elements, matrix->elements, elements);
    memcpy(copy.matrix.scales, matrix->scales, scales);
    return copy;
}

static void exact_free(struct exact *copy)
{
    free(copy->matrix.elements - 1);
    free(copy->matrix.scales - 1);
}

// One vector of a matrix as a matrix.
static struct nvfp4 row_of(const struct nvfp4 *matrix, size_t row)
{
    return (struct nvfp4){
        .elements = matrix->elements + nvfp4_elements_bytes(row, matrix->length),
        .scales = matrix->scales + nvfp4_scales_bytes(row, matrix->length),
        .rows = 1,
        .length = matrix->length,
        .exponent = matrix->exponent,
    };
}

// The product of two drawn matrices of the given sizes: its sums are those
// of its vectors taken two at a time, and they are the sums of the portable
// code.
static void check_shape(uint8_t number, size_t a_rows, size_t b_rows, size_t length)
{
    const unsigned features = cpu_features();
    struct exact a = exact_copy(draw_matrix(&first, number, a_rows, length));
    struct exact b = exact_copy(draw_matrix(&first, (uint8_t)(number + 1), b_rows, length));
    bool same = true;

    multiply_checked(sums, &a.matrix, &b.matrix);
    for (size_t i = 0; i < a_rows; i++) {
        for (size_t j = 0; j < b_rows; j++) {
            const struct nvfp4 x = row_of(&a.matrix, i);
            const struct nvfp4 y = row_of(&b.matrix, j);
            int64_t sum;

            nvfp4_sums(&sum, &x, &y);
            same &= sum == sums[i * b_rows + j];
        }
    }
    CHECK(same);

    cpu_limit(0);
    multiply_checked(sums_again, &a.matrix, &b.matrix);
    cpu_limit(features);
    CHECK(memcmp(sums, sums_again, a_rows * b_rows * sizeof *sums) == 0);
    exact_free(&a);
    exact_free(&b);
}

// Numbers of vectors and lengths around the sizes that the code works in.
static void test_shapes(void)
{
    static const size_t rows[] = {1, 2, 3, 4, 5, 7, 15, 16, 17, 31, 32, 33, 40};
    static const size_t lengths[] = {64, 128, 192, 256, 448, 512, 576, 1024, 1088};
    // More vectors than a vector has elements, as the heads of attention
    // have them: vectors of one matrix, of the other, and the length.
    static const size_t many[][3] = {{300, 5, 64}, {5, 300, 64}, {270, 5, 192}, {4, 257, 128}};
    uint8_t number = 20;

    static_assert(20 + 2 * COUNT(lengths) * COUNT(rows) <= 256);
    for (size_t l = 0; l < COUNT(lengths); l++) {
        for (size_t r = 0; r < COUNT(rows); r++) {
            check_shape(number, rows[r], rows[(r + l + 3) % COUNT(rows)], lengths[l]);
            number += 2;
        }
    }
    // Their bytes are drawn as those of other matrices are, to these sizes.
    for (size_t m = 0; m < COUNT(many); m++) {
        check_shape((uint8_t)(2 * m), many[m][0], many[m][1], many[m][2]);
    }
}

// Whether a matrix is valid with two scales of the given exponents at two
// places of one of its groups and no other scale in that group. The group
// is left as it was.
static bool valid_with(struct slot *slot, size_t group, size_t one, unsigned low, size_t other,
                       unsigned high)
{
    uint8_t *const scales = slot->scales + group * (NVFP4_GROUP / NVFP4_BLOCK);
    uint8_t kept[NVFP4_GROUP / NVFP4_BLOCK];

    memcpy(kept, scales, sizeof kept);
    memset(scales, 0, sizeof kept);
    scales[one] = (uint8_t)(low << 3 | 1);
    scales[other] = (uint8_t)(high << 3 | 6);
    const bool valid = nvfp4_valid(&slot->matrix);

    memcpy(scales, kept, sizeof kept);
    return valid;
}

// A matrix that is valid, and then one thing wrong with it at a time. It
// has more groups than the vector code takes at a time, and some left over.
static void test_valid(void)
{
    enum : size_t { ROWS = 2, LENGTH = 1216, GROUPS = ROWS * LENGTH / NVFP4_GROUP };
    struct nvfp4 *const matrix = draw_matrix(&first, 13, ROWS, LENGTH);

    static_assert(GROUPS == 38);
    CHECK(nvfp4_valid(matrix));

    // The sizes and the exponent.
    matrix->length = LENGTH - 1;
    CHECK(!nvfp4_valid(matrix));
    matrix->length = LENGTH - NVFP4_BLOCK;
    CHECK(!nvfp4_valid(matrix));
    matrix->length = LENGTH;
    matrix->exponent = NVFP4_EXPONENT_MIN - 1;
    CHECK(!nvfp4_valid(matrix));
    matrix->exponent = NVFP4_EXPONENT_MAX + 1;
    CHECK(!nvfp4_valid(matrix));
    matrix->exponent = NVFP4_EXPONENT_MIN;
    CHECK(nvfp4_valid(matrix));
    matrix->exponent = NVFP4_EXPONENT_MAX;
    CHECK(nvfp4_valid(matrix));
    matrix->rows = 0;
    CHECK(nvfp4_valid(matrix));
    matrix->rows = ROWS;
    matrix->length = 0;
    CHECK(nvfp4_valid(matrix));
    matrix->length = LENGTH;

    // The longest vector is valid, one group more is not. Its scales are
    // all zero.
    struct nvfp4 *const longest = shape(&second, 1, NVFP4_LENGTH_MAX);
    memset(second.scales, 0, sizeof second.scales);
    CHECK(nvfp4_valid(longest));
    longest->length += NVFP4_GROUP;
    CHECK(!nvfp4_valid(longest));

    // Every byte that is not a scale, at every place of the matrix.
    bool refused = true;
    for (size_t at = 0; at < nvfp4_scales_bytes(ROWS, LENGTH); at++) {
        const uint8_t scale = first.scales[at];

        for (unsigned byte = NVFP4_SCALE_MAX + 1; byte < 256; byte++) {
            first.scales[at] = (uint8_t)byte;
            refused &= !nvfp4_valid(matrix);
        }
        first.scales[at] = scale;
    }
    CHECK(refused);
    CHECK(nvfp4_valid(matrix));

    // The scales of a group: any two exponents, at any two of its places,
    // the other two scales zero. They are valid if they are no more than
    // one apart, and an exponent of zero counts as one. In the first group,
    // in one in the middle and in the last.
    static const size_t groups[] = {0, 13, GROUPS - 1};
    bool right = true;

    for (size_t g = 0; g < COUNT(groups); g++) {
        for (unsigned low = 0; low < 16; low++) {
            for (unsigned high = 0; high < 16; high++) {
                const unsigned x = low == 0 ? 1 : low;
                const unsigned y = high == 0 ? 1 : high;

                for (size_t pair = 0; pair < 12; pair++) {
                    const size_t one = pair / 3;
                    const size_t other = (one + 1 + pair % 3) % 4;

                    right &= valid_with(&first, groups[g], one, low, other, high) ==
                             (x <= y + 1 && y <= x + 1);
                }
            }
        }
    }
    CHECK(right);

    // In every group: two exponents that are two apart, either of them at
    // any place, and two that are one apart.
    for (size_t group = 0; group < GROUPS; group++) {
        for (size_t one = 0; one < 4; one++) {
            const size_t other = (one + 1 + group % 3) % 4;

            right &= !valid_with(&first, group, one, 9, other, 11);
            right &= !valid_with(&first, group, one, 3, other, 1);
            right &= valid_with(&first, group, one, 10, other, 11);
            right &= valid_with(&first, group, one, 0, other, 2);
        }
    }
    CHECK(right);

    // A scale of zero has no exponent to compare: the lowest and the
    // highest exponent beside zeros, and a group of nothing else.
    for (size_t group = 0; group < GROUPS; group++) {
        uint8_t *const scales = first.scales + group * (NVFP4_GROUP / NVFP4_BLOCK);
        uint8_t kept[NVFP4_GROUP / NVFP4_BLOCK];

        memcpy(kept, scales, sizeof kept);
        memset(scales, 0, sizeof kept);
        right &= nvfp4_valid(matrix);
        scales[group % 4] = NVFP4_SCALE_MAX;
        right &= nvfp4_valid(matrix);
        scales[group % 4] = 1;
        right &= nvfp4_valid(matrix);
        memcpy(scales, kept, sizeof kept);
    }
    CHECK(right);
    CHECK(nvfp4_valid(matrix));

    // Two groups with the same thing wrong, a multiple of eight groups
    // apart, which is as many as the vector code takes at a time: what is
    // found in the one does not undo what was found in the other.
    for (size_t group = 0; group + 8 < GROUPS; group++) {
        for (size_t apart = 8; group + apart < GROUPS; apart += 8) {
            uint8_t *const one = first.scales + group * (NVFP4_GROUP / NVFP4_BLOCK);
            uint8_t *const other = one + apart * (NVFP4_GROUP / NVFP4_BLOCK);
            const size_t place = group % 4;
            uint8_t kept[2][NVFP4_GROUP / NVFP4_BLOCK];

            memcpy(kept[0], one, sizeof kept[0]);
            memcpy(kept[1], other, sizeof kept[1]);
            // A byte that is no scale: the first of them, and the last.
            one[place] = other[place] = NVFP4_SCALE_MAX + 1;
            right &= !nvfp4_valid(matrix);
            one[place] = other[place] = 0xff;
            right &= !nvfp4_valid(matrix);
            // Two exponents that are two apart.
            memset(one, 0, sizeof kept[0]);
            one[place] = 9 << 3 | 1;
            one[(place + 1 + group / 4 % 3) % 4] = 11 << 3 | 6;
            memcpy(other, one, sizeof kept[0]);
            right &= !nvfp4_valid(matrix);
            memcpy(one, kept[0], sizeof kept[0]);
            memcpy(other, kept[1], sizeof kept[1]);
        }
    }
    CHECK(right);
    CHECK(nvfp4_valid(matrix));
}

// The functions as calls that take one pointer: the two products of two
// matrices, the values of one, the matrix of the floats, and the float of
// a sum with an exponent.
static void run_sums(void *argument)
{
    const struct nvfp4 *const matrices = argument;

    nvfp4_sums(sums, &matrices[0], &matrices[1]);
}

static void run_product(void *argument)
{
    const struct nvfp4 *const matrices = argument;

    nvfp4_product(product, &matrices[0], &matrices[1]);
}

static void run_values(void *argument)
{
    nvfp4_values(floats, argument);
}

static void run_quantize(void *argument)
{
    nvfp4_quantize(argument, floats);
}

static void run_quantize_random(void *argument)
{
    static const uint8_t key[NVFP4_KEY_BYTES];

    nvfp4_quantize_random(argument, floats, key, 0);
}

static void run_quantize_transposable(void *argument)
{
    nvfp4_quantize_transposable(argument, floats);
}

// The transpose of the first of two matrices into the second.
static void run_transpose(void *argument)
{
    struct nvfp4 *const matrices = argument;

    nvfp4_transpose(&matrices[1], &matrices[0]);
}

static void run_float(void *argument)
{
    const int *const exponent = argument;
    volatile float value = nvfp4_float(1, *exponent);

    (void)value;
}

// What the functions refuse: each of those calls ends in abort().
static void test_refused(void)
{
    struct nvfp4 matrices[2];

    matrices[0] = *draw_matrix(&first, 14, 2, 128);
    matrices[1] = *draw_matrix(&second, 15, 3, 128);
    CHECK(!check_aborts(run_sums, matrices));
    CHECK(!check_aborts(run_product, matrices));
    CHECK(!check_aborts(run_values, &matrices[0]));

    // Vectors of two lengths.
    matrices[1].length = 64;
    CHECK(check_aborts(run_sums, matrices));
    CHECK(check_aborts(run_product, matrices));
    matrices[1].length = 128;

    // A matrix that is not valid, on either side.
    for (size_t side = 0; side < 2; side++) {
        struct slot *const slot = side == 0 ? &first : &second;
        const uint8_t scale = slot->scales[5];

        slot->scales[5] = NVFP4_SCALE_MAX + 1;
        CHECK(check_aborts(run_sums, matrices));
        CHECK(check_aborts(run_product, matrices));
        CHECK(check_aborts(run_values, &matrices[side]));
        slot->scales[5] = scale;
        matrices[side].exponent = NVFP4_EXPONENT_MAX + 1;
        CHECK(check_aborts(run_sums, matrices));
        CHECK(check_aborts(run_values, &matrices[side]));
        matrices[side].exponent = 0;
    }
    CHECK(!check_aborts(run_sums, matrices));

    // Floats for a matrix of a length that no matrix has.
    memset(floats, 0, 2 * NVFP4_LENGTH_MAX * sizeof *floats);
    struct nvfp4 *const matrix = shape(&first, 1, 128);
    CHECK(!check_aborts(run_quantize, matrix));
    matrix->length = 96;
    CHECK(check_aborts(run_quantize, matrix));
    matrix->length = NVFP4_LENGTH_MAX;
    CHECK(!check_aborts(run_quantize, matrix));
    matrix->length = NVFP4_LENGTH_MAX + NVFP4_GROUP;
    CHECK(check_aborts(run_quantize, matrix));

    // The same for random rounding, which numbers the vectors in 32 bits:
    // a matrix of vectors without elements has as many as that, and no
    // more.
    matrix->length = 128;
    CHECK(!check_aborts(run_quantize_random, matrix));
    matrix->length = 96;
    CHECK(check_aborts(run_quantize_random, matrix));
    matrix->length = NVFP4_LENGTH_MAX;
    CHECK(!check_aborts(run_quantize_random, matrix));
    matrix->length = NVFP4_LENGTH_MAX + NVFP4_GROUP;
    CHECK(check_aborts(run_quantize_random, matrix));
    matrix->length = 0;
    matrix->rows = (size_t)1 << 32;
    CHECK(!check_aborts(run_quantize_random, matrix));
    matrix->rows = ((size_t)1 << 32) + 1;
    CHECK(check_aborts(run_quantize_random, matrix));

    // A transposable matrix has whole 64s of vectors, which are no more
    // than a vector has elements at most.
    matrix->rows = 64;
    matrix->length = 128;
    CHECK(!check_aborts(run_quantize_transposable, matrix));
    matrix->length = 96;
    CHECK(check_aborts(run_quantize_transposable, matrix));
    matrix->length = 128;
    matrix->rows = 63;
    CHECK(check_aborts(run_quantize_transposable, matrix));
    matrix->rows = 32;
    CHECK(check_aborts(run_quantize_transposable, matrix));
    matrix->rows = 0;
    matrix->length = NVFP4_LENGTH_MAX;
    CHECK(!check_aborts(run_quantize_transposable, matrix));
    matrix->length = NVFP4_LENGTH_MAX + NVFP4_GROUP;
    CHECK(check_aborts(run_quantize_transposable, matrix));
    matrix->length = 0;
    matrix->rows = NVFP4_LENGTH_MAX;
    CHECK(!check_aborts(run_quantize_transposable, matrix));
    matrix->rows = NVFP4_LENGTH_MAX + NVFP4_GROUP;
    CHECK(check_aborts(run_quantize_transposable, matrix));

    // The transpose of a matrix that is transposable, into a matrix of its
    // sizes the other way round.
    draw_floats(floats, 64 * 128, 32, 110, 30, 16);
    matrices[0] = *transposable_checked(&first, 64, 128, floats);
    matrices[1] = *shape(&second, 128, 64);
    CHECK(!check_aborts(run_transpose, matrices));
    matrices[1].rows = 64;
    CHECK(check_aborts(run_transpose, matrices));
    matrices[1].rows = 128;
    matrices[1].length = 128;
    CHECK(check_aborts(run_transpose, matrices));
    matrices[1].length = 64;
    first.scales[3] ^= 1;
    CHECK(nvfp4_valid(&matrices[0]) && check_aborts(run_transpose, matrices));
    first.scales[3] ^= 1;
    CHECK(!check_aborts(run_transpose, matrices));

    // A float for an exponent that no sum has.
    int exponent = -116;
    CHECK(!check_aborts(run_float, &exponent));
    exponent = 60;
    CHECK(!check_aborts(run_float, &exponent));
    exponent = -117;
    CHECK(check_aborts(run_float, &exponent));
    exponent = 61;
    CHECK(check_aborts(run_float, &exponent));
}

// A product without vectors, or of vectors without elements, writes
// nothing or zeros.
static void test_empty(void)
{
    struct nvfp4 *const a = draw_matrix(&first, 16, 2, 64);
    struct nvfp4 *const b = draw_matrix(&second, 17, 3, 64);

    b->rows = 0;
    multiply_checked(sums, a, b);
    b->rows = 3;
    a->rows = 0;
    multiply_checked(sums, a, b);
    a->rows = 2;
    a->length = 0;
    b->length = 0;
    multiply_checked(sums, a, b);
    for (size_t i = 0; i < 6; i++) {
        CHECK(sums[i] == 0 && bits_of(product[i]) == 0);
    }

    // The matrix of no floats has the lowest exponent and nothing else,
    // whichever function makes it, and so has its transpose.
    static const uint8_t key[NVFP4_KEY_BYTES];

    for (size_t kind = 0; kind < 2; kind++) {
        const size_t rows = kind == 0 ? 0 : NVFP4_GROUP;
        const size_t length = kind == 0 ? NVFP4_GROUP : 0;

        CHECK(quantize_checked(&first, rows, length, floats)->exponent == NVFP4_EXPONENT_MIN);
        CHECK(random_checked(&first, rows, length, floats, key, 1)->exponent ==
              NVFP4_EXPONENT_MIN);
        CHECK(transposable_checked(&first, rows, length, floats)->exponent ==
              NVFP4_EXPONENT_MIN);
        struct nvfp4 *const transpose = shape(&second, length, rows);

        transpose->exponent = NVFP4_EXPONENT_MAX + 1;
        nvfp4_transpose(transpose, &first.matrix);
        CHECK(guards_hold(&second) && transpose->exponent == NVFP4_EXPONENT_MIN);
    }
}

// What a function reads and writes lies within the arrays that it is given.
// Here every array ends where the process has no memory, and then begins
// there: the floats, the two arrays of a matrix and of its transpose, the
// values, and the sums and the floats of a product. The vectors are of a
// length that the code takes four groups at a time and then one. Each
// function does there what it does in other memory.
static void test_fenced(void)
{
    enum : size_t { ROWS = 64, LENGTH = 320, FLOATS = ROWS * LENGTH, FEW = 16, SPANS = 8 };
    static const uint8_t key[NVFP4_KEY_BYTES] = {7};
    const size_t bytes[SPANS] = {
        FLOATS * sizeof(float),
        nvfp4_elements_bytes(ROWS, LENGTH),
        nvfp4_scales_bytes(ROWS, LENGTH),
        nvfp4_elements_bytes(LENGTH, ROWS),
        nvfp4_scales_bytes(LENGTH, ROWS),
        FLOATS * sizeof(float),
        ROWS * FEW * sizeof(int64_t),
        ROWS * FEW * sizeof(float),
    };

    static_assert((size_t)FLOATS <= TURNED_MAX && ROWS * FEW <= ROWS_MAX * ROWS_MAX);
    draw_floats(floats, FLOATS, 33, 110, 30, 16);
    for (size_t before = 0; before < 2; before++) {
        uint8_t *spans[SPANS];
        uint8_t *at[SPANS];
        size_t lens[SPANS];

        for (size_t i = 0; i < SPANS; i++) {
            spans[i] = check_fenced(bytes[i], &lens[i]);
            at[i] = before != 0 ? spans[i] : spans[i] + lens[i] - bytes[i];
        }
        float *const values = (float *)(void *)at[0];
        struct nvfp4 matrix = {at[1], at[2], ROWS, LENGTH, 0};
        struct nvfp4 transpose = {at[3], at[4], LENGTH, ROWS, 0};

        memcpy(values, floats, bytes[0]);
        nvfp4_quantize(&matrix, values);
        CHECK(nvfp4_valid(&matrix));
        CHECK(same_matrix(&matrix, quantize_checked(&first, ROWS, LENGTH, floats)));
        nvfp4_quantize_random(&matrix, values, key, 9);
        CHECK(same_matrix(&matrix, random_checked(&first, ROWS, LENGTH, floats, key, 9)));
        nvfp4_quantize_transposable(&matrix, values);
        CHECK(nvfp4_transposable(&matrix));
        CHECK(same_matrix(&matrix, transposable_checked(&first, ROWS, LENGTH, floats)));
        nvfp4_transpose(&transpose, &matrix);
        nvfp4_transpose(shape(&second, LENGTH, ROWS), &first.matrix);
        CHECK(same_matrix(&transpose, &second.matrix));

        // The vector that lies at the fence, by itself.
        const struct nvfp4 last = row_of(&matrix, before != 0 ? 0 : ROWS - 1);

        CHECK(nvfp4_valid(&last));
        nvfp4_values((float *)(void *)at[5], &matrix);
        nvfp4_values(values_of, &first.matrix);
        CHECK(memcmp(at[5], values_of, bytes[5]) == 0);

        // The matrix with its first vectors, and the other way round.
        struct nvfp4 few = matrix;
        struct nvfp4 few_first = first.matrix;

        few.rows = FEW;
        few_first.rows = FEW;
        nvfp4_sums((int64_t *)(void *)at[6], &matrix, &few);
        nvfp4_product((float *)(void *)at[7], &matrix, &few);
        multiply_checked(sums, &first.matrix, &few_first);
        CHECK(memcmp(at[6], sums, bytes[6]) == 0 && memcmp(at[7], product, bytes[7]) == 0);
        nvfp4_sums((int64_t *)(void *)at[6], &few, &matrix);
        multiply_checked(sums, &few_first, &first.matrix);
        CHECK(memcmp(at[6], sums, bytes[6]) == 0);
        for (size_t i = 0; i < SPANS; i++) {
            check_unfenced(spans[i], lens[i]);
        }
    }
}

#if defined(__OPTIMIZE__) && !defined(__SANITIZE_ADDRESS__)

// The stack that the functions take, which nvfp4.h puts below 32 KiB: with
// vectors enough for more than one tile on either side, and a length that
// the code takes in pieces and a rest. An unoptimized build is left out,
// and one with AddressSanitizer, which makes the frames larger.
static void test_stack(void)
{
    enum : size_t { MOST = 32 * 1024 };
    struct nvfp4 matrices[2];

    matrices[0] = *draw_matrix(&first, 18, 17, 1088);
    matrices[1] = *draw_matrix(&second, 19, 21, 1088);
    CHECK(check_stack(run_sums, matrices).len < MOST);
    CHECK(check_stack(run_product, matrices).len < MOST);
    CHECK(check_stack(run_values, &matrices[0]).len < MOST);
    draw_floats(floats, 64 * 1088, 9, 110, 30, 16);
    CHECK(check_stack(run_quantize, &matrices[0]).len < MOST);
    CHECK(check_stack(run_quantize_random, &matrices[0]).len < MOST);
    matrices[0] = *shape(&first, 64, 1088);
    CHECK(check_stack(run_quantize_transposable, &matrices[0]).len < MOST);
    matrices[1] = *shape(&second, 1088, 64);
    CHECK(check_stack(run_transpose, matrices).len < MOST);
}

#endif

// On a card.

enum : size_t {
    // The most vectors that the two matrices of a product have where their
    // numbers are tried one after another: more than two blocks take on
    // either side, on either kind of card.
    CARD_ROWS_A = 129,
    CARD_ROWS_B = 129,
    // The longest of their vectors where there are that many: the floats
    // of such a matrix are drawn from five bytes each.
    CARD_LENGTH = 832,
    // The tiles of the product that has a tile for each place in one, and
    // the most sums of a product on a card, which are its sums.
    CARD_TILES_A = 32,
    CARD_TILES_B = 16,
    CARD_SUMS = 32 * CARD_TILES_A * 16 * CARD_TILES_B,
};

static_assert(5 * CARD_ROWS_A * CARD_LENGTH <= STREAM_MAX);
static_assert(CARD_ROWS_A * CARD_ROWS_B <= CARD_SUMS);

// What the processor computes, and what a card does: its results lie
// between numbers that hold UNWRITTEN in every byte, as many before them
// as GUARD says and at least as many after them.
static int64_t wide_sums[CARD_SUMS];
static float wide_product[CARD_SUMS];
static int64_t card_sums[GUARD + CARD_SUMS + GUARD];
static float card_floats[GUARD + CARD_SUMS + GUARD];

// Whether the bytes around `len` bytes that begin `before` bytes into an
// array of `all` bytes are as they were.
static bool around_holds(const void *array, size_t before, size_t len, size_t all)
{
    const uint8_t *const bytes = array;

    return all_bytes(bytes, before, UNWRITTEN) &&
           all_bytes(bytes + before + len, all - before - len, UNWRITTEN);
}

// The two products of two matrices on a card, set against those of the
// processor. A matrix is put on the card and fetched back as it was. The
// card writes its results into the middle of a piece of memory, and
// nothing beside them.
static void card_multiply_checked(struct card *card, const struct nvfp4 *a,
                                  const struct nvfp4 *b)
{
    const size_t count = a->rows * b->rows;
    const size_t sums_bytes = (GUARD + count + GUARD) * sizeof(int64_t);
    const size_t floats_bytes = (GUARD + count + GUARD) * sizeof(float);
    struct nvfp4_card on_a = {.rows = SIZE_MAX, .length = SIZE_MAX, .exponent = INT_MAX};
    struct nvfp4_card on_b = on_a;
    struct card_memory out = {0};

    assert(count <= CARD_SUMS);
    nvfp4_sums(wide_sums, a, b);
    nvfp4_product(wide_product, a, b);
    if (!card_allocate(card, &on_a.memory, nvfp4_card_bytes(a->rows, a->length)) ||
        !card_allocate(card, &on_b.memory, nvfp4_card_bytes(b->rows, b->length)) ||
        !card_allocate(card, &out, sums_bytes)) {
        CHECK(false);
        return;
    }
    CHECK(nvfp4_card_put(card, &on_a, a));
    CHECK(nvfp4_card_put(card, &on_b, b));
    CHECK(on_a.rows == a->rows && on_a.length == a->length && on_a.exponent == a->exponent);
    CHECK(on_b.rows == b->rows && on_b.length == b->length && on_b.exponent == b->exponent);

    struct nvfp4 *const back = shape(&third, a->rows, a->length);

    back->exponent = INT_MAX;
    CHECK(nvfp4_card_get(card, back, &on_a));
    CHECK(guards_hold(&third) && back->exponent == a->exponent);
    CHECK(memcmp(third.elements, a->elements, nvfp4_elements_bytes(a->rows, a->length)) == 0);
    CHECK(memcmp(third.scales, a->scales, nvfp4_scales_bytes(a->rows, a->length)) == 0);

    memset(card_sums, UNWRITTEN, sums_bytes);
    CHECK(card_write(card, out, card_sums, sums_bytes));
    CHECK(nvfp4_card_sums(card, card_part(out, GUARD * sizeof(int64_t), count * sizeof(int64_t)),
                          &on_a, &on_b));
    CHECK(card_read(card, card_sums, out, sums_bytes));
    CHECK(around_holds(card_sums, GUARD * sizeof(int64_t), count * sizeof(int64_t), sums_bytes));
    CHECK(memcmp(card_sums + GUARD, wide_sums, count * sizeof(int64_t)) == 0);

    memset(card_floats, UNWRITTEN, floats_bytes);
    CHECK(card_write(card, out, card_floats, floats_bytes));
    CHECK(nvfp4_card_product(card, card_part(out, GUARD * sizeof(float), count * sizeof(float)),
                             &on_a, &on_b));
    CHECK(card_read(card, card_floats, out, floats_bytes));
    CHECK(around_holds(card_floats, GUARD * sizeof(float), count * sizeof(float),
                       floats_bytes));
    CHECK(memcmp(card_floats + GUARD, wide_product, count * sizeof(float)) == 0);

    card_free(card, out);
    card_free(card, on_b.memory);
    card_free(card, on_a.memory);
    CHECK(card->failure == 0);
}

// The products of the model, whose digests are compared with what the card
// itself returned.
static void test_card_products(struct card *card)
{
    for (size_t c = 0; c < COUNT(nvfp4_multiplied); c++) {
        const struct nvfp4_multiplied *const multiplied = &nvfp4_multiplied[c];
        const struct nvfp4_matrix *const left = &nvfp4_matrices[multiplied->a];
        const struct nvfp4_matrix *const right = &nvfp4_matrices[multiplied->b];
        const struct nvfp4 *const a =
            draw_matrix(&first, left->number, left->rows, left->length);
        const struct nvfp4 *const b =
            draw_matrix(&second, right->number, right->rows, right->length);
        const size_t count = a->rows * b->rows;

        card_multiply_checked(card, a, b);
        check_sums_digest(card_sums + GUARD, count, multiplied->sums);
        check_floats_digest(card_floats + GUARD, count, multiplied->product);
    }
}

// The largest sums, which are also the longest that a card adds as floats,
// and the sums of nothing.
static void test_card_largest(struct card *card)
{
    for (size_t c = 0; c < COUNT(nvfp4_largest); c++) {
        const struct nvfp4_largest *const largest = &nvfp4_largest[c];
        const struct nvfp4 *const a = largest_matrix(&first, largest->a_rows, largest->length,
                                                     largest->a_code, largest->a_scales);
        const struct nvfp4 *const b = largest_matrix(&second, largest->b_rows, largest->length,
                                                     largest->b_code, largest->b_scales);
        bool same = true;

        card_multiply_checked(card, a, b);
        for (size_t i = 0; i < a->rows * b->rows; i++) {
            same &= card_sums[GUARD + i] == largest->sum &&
                    bits_of(card_floats[GUARD + i]) == largest->product;
        }
        CHECK(same);
    }
}

// A vector whose sum with another like it leaves the floats of a card: a
// group under the largest scale, and one under a small scale.
static void set_wide(struct slot *slot, size_t row)
{
    static const uint8_t scales[] = {0x7e, 0x7e, 0x7e, 0x7e, 0x09, 0x09, 0x09, 0x09};
    const size_t length = slot->matrix.length;

    assert(length == NVFP4_BLOCK * sizeof scales);
    memset(slot->elements + nvfp4_elements_bytes(row, length), 0x77, length / 2);
    memcpy(slot->scales + nvfp4_scales_bytes(row, length), scales, sizeof scales);
}

// One sum in a warp that is not exact as a float, and zeros beside it. The
// product has a tile for each place of that sum in a tile, so each thread
// of a warp is once the only one whose sums need the integers, with each
// of its sixteen pairs.
static void test_card_single(struct card *card)
{
    enum : size_t { A_ROWS = 32 * CARD_TILES_A, B_ROWS = 16 * CARD_TILES_B, LENGTH = 128 };
    // 64 products of 12 * 14 with itself, 28 places up, and 64 of 12 * 9
    // with itself.
    const int64_t wide = INT64_C(484884628595712);
    struct nvfp4 *const a = shape(&first, A_ROWS, LENGTH);
    struct nvfp4 *const b = shape(&second, B_ROWS, LENGTH);
    bool same = true;

    static_assert(64 * (12 * 14 * 12 * 14) * (INT64_C(1) << 28) + 64 * (12 * 9 * 12 * 9) ==
                  INT64_C(484884628595712));
    memset(first.elements, 0, nvfp4_elements_bytes(A_ROWS, LENGTH));
    memset(first.scales, 0, nvfp4_scales_bytes(A_ROWS, LENGTH));
    memset(second.elements, 0, nvfp4_elements_bytes(B_ROWS, LENGTH));
    memset(second.scales, 0, nvfp4_scales_bytes(B_ROWS, LENGTH));
    for (size_t tile = 0; tile < CARD_TILES_A; tile++) {
        set_wide(&first, 32 * tile + tile);
    }
    for (size_t tile = 0; tile < CARD_TILES_B; tile++) {
        set_wide(&second, 16 * tile + tile);
    }
    card_multiply_checked(card, a, b);
    for (size_t row = 0; row < A_ROWS; row++) {
        for (size_t column = 0; column < B_ROWS; column++) {
            const bool both = row % 32 == row / 32 && column % 16 == column / 16;

            same &= card_sums[GUARD + row * B_ROWS + column] == (both ? wide : 0);
        }
    }
    CHECK(same);
}

// Makes `code` the first element of a block of a vector, under a scale.
// The other elements of the block stay as they are: zeros here.
static void set_first(struct slot *slot, size_t row, size_t block, uint8_t code, uint8_t scale)
{
    const size_t length = slot->matrix.length;

    slot->elements[nvfp4_elements_bytes(row, length) + block * (NVFP4_BLOCK / 2)] = code;
    slot->scales[nvfp4_scales_bytes(row, length) + block] = scale;
}

// The vector of the 32 and the vector of the sixteen of a warp whose sum
// is pair `pair` of a thread. A thread has the two words `quarter` of the
// vectors `vector` of each eight, and sixteen pairs: by the half of the 32,
// by the half of the sixteen, and by the four results of an instruction.
static size_t pair_row(size_t vector, size_t pair)
{
    return vector + 16 * (pair / 8) + 8 * (pair % 4 / 2);
}

static size_t pair_column(size_t quarter, size_t pair)
{
    return 2 * quarter + 8 * (pair / 4 % 2) + pair % 2;
}

// What happens to a pair of a thread in test_card_pairs.
enum : size_t {
    // It gets a sum below the last place of its float, and is the only
    // pair of its warp whose sum is not exact.
    PAIR_ALONE,
    // The same, to that pair of every thread of the warp at a time.
    PAIR_EVERY,
    // The same after a sum of one last place, added or taken away, by
    // which its float is the only one of the warp that is not as the
    // others are.
    PAIR_ABOVE,
    PAIR_BELOW,
    // It gets a sum of one last place, and the three other pairs of its
    // instruction in its thread get the small one.
    PAIR_BESIDE,
    PAIR_KINDS,
};

// The sixteen pairs of a thread are told apart, and so are the threads of
// a warp. After the first group every pair of a product holds the same
// float. Then a pair gets a sum below the last place of that float, which
// sends its warp to the integers. A program that took the float or the
// result of another pair for this pair's would send the warp as well on
// nearly any numbers, and return the same sums. On these it would not:
//
// - The pair is alone. Its sum rounded down is the float as it was, and
//   so is the sum of any other pair rounded up.
// - Every thread of the warp has that pair at a time: a comparison that
//   is turned around finds no thread whose sum is exact.
// - The float of the pair is one last place below every other, or above.
//   With another float in place of its own in one of its two sums, the
//   two come out the same.
// - The pair gets one last place, which its float takes, and the three
//   other pairs of its instruction get the small sum. With the result of
//   that pair in place of their own, their sums are exact.
static void test_card_pairs(struct card *card)
{
    enum : size_t {
        TILES = 8,
        A_ROWS = 32 * TILES,
        B_ROWS = 16 * TILES,
        LENGTH = 3 * NVFP4_GROUP,
        PAIRS = 16,
        CASES = PAIR_KINDS * PAIRS,
    };
    // Elements: a half, four, and six twice in a byte. Scales: two of
    // mantissa 8 whose product is thirteen places up.
    enum : uint8_t { HALF = 1, FOUR = 6, MINUS = 8, SIXES = 0x77, ROW = 0x40, COLUMN = 0x38 };
    // The sum of the first group: 64 products of 12 * 14 with itself, 28
    // places up. Its float has 2^25 for its last place, which is a product
    // of 8 * 8 with itself, and the sum that does not fit is one of 1 * 8
    // with itself.
    const int64_t whole = INT64_C(441) << 40;
    const int64_t place = INT64_C(1) << 25;
    const int64_t small = INT64_C(1) << 19;
    // What the pair comes to, and how many sums of its warp are not the
    // whole and how many are the whole and the small sum.
    const int64_t pair_sums[PAIR_KINDS] = {
        [PAIR_ALONE] = whole + small,          [PAIR_EVERY] = whole + small,
        [PAIR_ABOVE] = whole + place + small,  [PAIR_BELOW] = whole - place + small,
        [PAIR_BESIDE] = whole + place,
    };
    static const size_t changed[PAIR_KINDS] = {
        [PAIR_ALONE] = 1, [PAIR_EVERY] = 32, [PAIR_ABOVE] = 1, [PAIR_BELOW] = 1, [PAIR_BESIDE] = 4,
    };
    static const size_t smalls[PAIR_KINDS] = {
        [PAIR_ALONE] = 1, [PAIR_EVERY] = 32, [PAIR_ABOVE] = 0, [PAIR_BELOW] = 0, [PAIR_BESIDE] = 3,
    };

    static_assert(64 * (12 * 14 * 12 * 14) * (INT64_C(1) << 28) == INT64_C(441) << 40);
    static_assert((INT64_C(441) << 40) >> 48 == 1 && 48 - 23 == 25);
    static_assert(((8 * 8) * (8 * 8)) << 13 == 1 << 25 && ((1 * 8) * (1 * 8)) << 13 == 1 << 19);
    static_assert(CASES % TILES == 0);

    // A product has a case in each tile of the first matrix, with another
    // tile of the second from product to product, so that every warp of a
    // block comes to them. The small sum comes with the second group, and
    // where a last place comes before it, with the third.
    for (size_t done = 0; done < CASES; done += TILES) {
        struct nvfp4 *const a = shape(&first, A_ROWS, LENGTH);
        struct nvfp4 *const b = shape(&second, B_ROWS, LENGTH);
        bool same = true;

        memset(first.elements, 0, nvfp4_elements_bytes(A_ROWS, LENGTH));
        memset(first.scales, 0, nvfp4_scales_bytes(A_ROWS, LENGTH));
        memset(second.elements, 0, nvfp4_elements_bytes(B_ROWS, LENGTH));
        memset(second.scales, 0, nvfp4_scales_bytes(B_ROWS, LENGTH));
        for (size_t row = 0; row < A_ROWS; row++) {
            memset(first.elements + nvfp4_elements_bytes(row, LENGTH), SIXES, NVFP4_GROUP / 2);
            memset(first.scales + nvfp4_scales_bytes(row, LENGTH), NVFP4_SCALE_MAX, 4);
        }
        for (size_t row = 0; row < B_ROWS; row++) {
            memset(second.elements + nvfp4_elements_bytes(row, LENGTH), SIXES, NVFP4_GROUP / 2);
            memset(second.scales + nvfp4_scales_bytes(row, LENGTH), NVFP4_SCALE_MAX, 4);
        }
        for (size_t tile = 0; tile < TILES; tile++) {
            const size_t kind = (done + tile) / PAIRS;
            const size_t pair = (done + tile) % PAIRS;
            const size_t rows = 32 * tile;
            const size_t columns = 16 * ((tile + done / TILES) % TILES);
            const size_t vector = (done + tile) % 8;
            const size_t quarter = (done + tile) / 8 % 4;
            const size_t row = rows + pair_row(vector, pair);
            const size_t column = columns + pair_column(quarter, pair);

            switch (kind) {
            case PAIR_ALONE:
                set_first(&first, row, 4, HALF, ROW);
                set_first(&second, column, 4, HALF, COLUMN);
                break;
            case PAIR_EVERY:
                for (size_t thread = 0; thread < 32; thread++) {
                    set_first(&first, rows + pair_row(thread / 4, pair), 4, HALF, ROW);
                    set_first(&second, columns + pair_column(thread % 4, pair), 4, HALF, COLUMN);
                }
                break;
            case PAIR_ABOVE:
            case PAIR_BELOW:
                set_first(&first, row, 4, FOUR, ROW);
                set_first(&second, column, 4, kind == PAIR_BELOW ? FOUR | MINUS : FOUR, COLUMN);
                set_first(&first, row, 8, HALF, ROW);
                set_first(&second, column, 8, HALF, COLUMN);
                break;
            default: {
                // Three blocks: the small sum of both vectors of the
                // eight with the other of the two, that of the other of
                // the eight with this one of the two, and the last place.
                const size_t other_row = rows + pair_row(vector, pair ^ 2);
                const size_t other_column = columns + pair_column(quarter, pair ^ 1);

                set_first(&first, row, 4, HALF, ROW);
                set_first(&first, other_row, 4, HALF, ROW);
                set_first(&second, other_column, 4, HALF, COLUMN);
                set_first(&first, other_row, 5, HALF, ROW);
                set_first(&second, column, 5, HALF, COLUMN);
                set_first(&first, row, 6, FOUR, ROW);
                set_first(&second, column, 6, FOUR, COLUMN);
                break;
            }
            }
        }
        card_multiply_checked(card, a, b);

        // The cases are what they were meant to be.
        for (size_t tile = 0; tile < TILES; tile++) {
            const size_t kind = (done + tile) / PAIRS;
            const size_t pair = (done + tile) % PAIRS;
            const size_t rows = 32 * tile;
            const size_t columns = 16 * ((tile + done / TILES) % TILES);
            const int64_t *const sums_of = wide_sums + rows * B_ROWS + columns;
            size_t not_whole = 0;
            size_t with_small = 0;

            for (size_t row = 0; row < 32; row++) {
                for (size_t column = 0; column < 16; column++) {
                    not_whole += sums_of[row * B_ROWS + column] != whole;
                    with_small += sums_of[row * B_ROWS + column] == whole + small;
                }
            }
            same &= not_whole == changed[kind] && with_small == smalls[kind];
            same &= sums_of[pair_row((done + tile) % 8, pair) * B_ROWS +
                            pair_column((done + tile) / 8 % 4, pair)] == pair_sums[kind];
        }
        CHECK(same);
    }
}

// Numbers of vectors around those that a warp and a block take of either
// matrix, on either kind of card, with vectors of a few lengths. A block
// takes 64 vectors of the first matrix, and of the second 32 on a card of
// the PTX kind and 64 on one of the other. Each pair of numbers comes with
// two kinds of matrices: drawn ones, whose scales are of every size, so
// that their sums leave the floats of the card again and again, and
// floats of nearly one size, whose sums stay there.
static void test_card_shapes(struct card *card)
{
    static const size_t a_rows[] = {1, 31, 32, 33, 63, 64, 65, 97, CARD_ROWS_A};
    static const size_t b_rows[] = {1, 15, 16, 17, 31, 32, 33, 49, 63, 64, 65, CARD_ROWS_B};
    static const size_t lengths[] = {64, 128, 448, CARD_LENGTH};

    static_assert(2 * COUNT(a_rows) * COUNT(b_rows) <= 256);
    for (size_t i = 0; i < COUNT(a_rows); i++) {
        for (size_t j = 0; j < COUNT(b_rows); j++) {
            const size_t length = lengths[(i + j) % COUNT(lengths)];
            const uint8_t number = (uint8_t)(2 * (i * COUNT(b_rows) + j));

            card_multiply_checked(card, draw_matrix(&first, number, a_rows[i], length),
                                  draw_matrix(&second, number + 1, b_rows[j], length));

            draw_floats(floats, a_rows[i] * length, number, 120, 3, 8);
            const struct nvfp4 *const a = quantize_checked(&first, a_rows[i], length, floats);

            draw_floats(floats, b_rows[j] * length, number + 1, 120, 3, 8);
            card_multiply_checked(card, a, quantize_checked(&second, b_rows[j], length, floats));
        }
    }
}

// The exponents of the two matrices at their limits, between which every
// product is a float.
static void test_card_exponents(struct card *card)
{
    static const int exponents[][2] = {{NVFP4_EXPONENT_MIN, NVFP4_EXPONENT_MIN},
                                       {NVFP4_EXPONENT_MAX, NVFP4_EXPONENT_MAX},
                                       {NVFP4_EXPONENT_MIN, NVFP4_EXPONENT_MAX}};
    struct nvfp4 *const a = draw_matrix(&first, 21, 5, 192);
    struct nvfp4 *const b = draw_matrix(&second, 22, 3, 192);

    for (size_t c = 0; c < COUNT(exponents); c++) {
        a->exponent = exponents[c][0];
        b->exponent = exponents[c][1];
        card_multiply_checked(card, a, b);
    }
}

// A product without vectors writes nothing, and one of vectors without
// elements writes zeros, as on the processor.
static void test_card_empty(struct card *card)
{
    struct nvfp4 *const a = draw_matrix(&first, 16, 2, 64);
    struct nvfp4 *const b = draw_matrix(&second, 17, 3, 64);

    b->rows = 0;
    card_multiply_checked(card, a, b);
    b->rows = 3;
    a->rows = 0;
    card_multiply_checked(card, a, b);
    a->rows = 2;
    a->length = 0;
    b->length = 0;
    card_multiply_checked(card, a, b);
    for (size_t i = 0; i < 6; i++) {
        CHECK(card_sums[GUARD + i] == 0 && bits_of(card_floats[GUARD + i]) == 0);
    }
}

// A matrix of `times` times the vectors of another, one after the other.
// Null without memory for it.
static struct nvfp4 *repeated(struct nvfp4 *to, const struct nvfp4 *of, size_t times)
{
    const size_t elements = nvfp4_elements_bytes(of->rows, of->length);
    const size_t scales = nvfp4_scales_bytes(of->rows, of->length);

    *to = (struct nvfp4){malloc(times * elements), malloc(times * scales), times * of->rows,
                         of->length, of->exponent};
    if (to->elements == nullptr || to->scales == nullptr) {
        return nullptr;
    }
    for (size_t i = 0; i < times; i++) {
        memcpy(to->elements + i * elements, of->elements, elements);
        memcpy(to->scales + i * scales, of->scales, scales);
    }
    return to;
}

// Products of more than 4 GiB: the sums and the floats that lie that far
// after the first are the processor's as well, and so are the first, which
// a card that counted the place of a result in 32 bits would write over.
// Only a card that gives a piece that large shows it. The matrices are the
// vectors of two small ones, over and over, so that every result is one of
// the small product: of the large ones the first vectors are read back,
// those around the place 4 GiB after the first result, and the last.
static void test_card_far(struct card *card)
{
    enum : size_t {
        SMALL_A = 128,
        SMALL_B = 96,
        TIMES_A = 256,
        // The vectors of the second matrix where the results are sums, of
        // eight bytes, and where they are floats, of four.
        TIMES_B = 171,
        TIMES_B_FLOATS = 342,
        LENGTH = 64,
        // The vectors of the first matrix that are read back: so many from
        // each of the three places, and the first of those in the middle.
        READ = 3,
        MIDDLE = 32703,
    };
    static const size_t from[3] = {0, MIDDLE, SMALL_A * TIMES_A - READ};
    const struct nvfp4 *const small_a = draw_matrix(&first, 18, SMALL_A, LENGTH);
    const struct nvfp4 *const small_b = draw_matrix(&second, 19, SMALL_B, LENGTH);
    const size_t bytes = SMALL_A * TIMES_A * SMALL_B * TIMES_B * sizeof(int64_t);
    const size_t part = READ * SMALL_B * TIMES_B * sizeof(int64_t);
    struct nvfp4 large_a;
    struct nvfp4 large_b;
    struct nvfp4 large_floats;
    struct nvfp4_card on_a = {0};
    struct nvfp4_card on_b = {0};
    struct nvfp4_card on_floats = {0};
    struct card_memory out;
    uint8_t *const read = malloc(part);
    bool same = true;

    static_assert(SMALL_B * TIMES_B_FLOATS * sizeof(float) == SMALL_B * TIMES_B * sizeof(int64_t));
    static_assert(SMALL_A * SMALL_B <= CARD_SUMS);
    // The place 4 GiB after the first result lies in the second of the
    // vectors that are read from the middle.
    static_assert((MIDDLE + 1) * SMALL_B * TIMES_B * sizeof(int64_t) < UINT64_C(1) << 32 &&
                  (MIDDLE + 2) * SMALL_B * TIMES_B * sizeof(int64_t) > UINT64_C(1) << 32);
    if (read == nullptr || repeated(&large_a, small_a, TIMES_A) == nullptr ||
        repeated(&large_b, small_b, TIMES_B) == nullptr ||
        repeated(&large_floats, small_b, TIMES_B_FLOATS) == nullptr) {
        CHECK(false);
        return;
    }
    if (!card_allocate(card, &out, bytes)) {
        CHECK(card->failure == 0);
        printf("skip the products beyond 4 GiB on %s: it has no piece that large\n",
               card->name);
    } else if (!card_allocate(card, &on_a.memory, nvfp4_card_bytes(large_a.rows, LENGTH)) ||
               !card_allocate(card, &on_b.memory, nvfp4_card_bytes(large_b.rows, LENGTH)) ||
               !card_allocate(card, &on_floats.memory,
                              nvfp4_card_bytes(large_floats.rows, LENGTH))) {
        CHECK(false);
    } else {
        nvfp4_sums(wide_sums, small_a, small_b);
        nvfp4_product(wide_product, small_a, small_b);
        CHECK(nvfp4_card_put(card, &on_a, &large_a) && nvfp4_card_put(card, &on_b, &large_b) &&
              nvfp4_card_put(card, &on_floats, &large_floats));
        for (size_t which = 0; which < 2; which++) {
            const size_t columns = which != 0 ? large_floats.rows : large_b.rows;
            const size_t each = which != 0 ? sizeof(float) : sizeof(int64_t);

            // What the card is to write over.
            memset(read, UNWRITTEN, part);
            for (size_t p = 0; p < 3; p++) {
                CHECK(card_write(card, card_part(out, from[p] * columns * each, part), read,
                                 part));
            }
            CHECK(which != 0 ? nvfp4_card_product(card, out, &on_a, &on_floats)
                              : nvfp4_card_sums(card, out, &on_a, &on_b));
            for (size_t p = 0; p < 3; p++) {
                CHECK(card_read(card, read, card_part(out, from[p] * columns * each, part),
                                part));
                for (size_t i = 0; i < READ * columns; i++) {
                    const size_t small = (from[p] + i / columns) % SMALL_A * SMALL_B +
                                         i % columns % SMALL_B;

                    same &= which != 0
                                ? memcmp(read + i * each, &wide_product[small], each) == 0
                                : memcmp(read + i * each, &wide_sums[small], each) == 0;
                }
            }
        }
        CHECK(same);
    }
    card_free(card, on_floats.memory);
    card_free(card, on_b.memory);
    card_free(card, on_a.memory);
    card_free(card, out);
    CHECK(card->failure == 0);
    free(large_floats.elements);
    free(large_floats.scales);
    free(large_b.elements);
    free(large_b.scales);
    free(large_a.elements);
    free(large_a.scales);
    free(read);
}

// Whether the memory of a card is memory of this process: a piece lies
// here at its address, with its bytes, whatever is written to it. It does
// where the programs are computed on the processor.
static bool card_here(struct card *card)
{
    struct card_memory memory;
    uint8_t written[GUARD];
    uint8_t found[GUARD];

    if (card->kind != CARD_SPIRV || !card_allocate(card, &memory, sizeof written)) {
        return false;
    }
    bool here = true;

    for (size_t round = 0; round < 2 && here; round++) {
        for (size_t i = 0; i < sizeof written; i++) {
            written[i] = (uint8_t)(151 * i + 89 * round + 7);
        }
        here = card_write(card, memory, written, sizeof written) && card_wait(card) &&
               check_peek(found, (uintptr_t)memory.address, sizeof found) &&
               memcmp(found, written, sizeof written) == 0;
    }
    card_free(card, memory);
    return here;
}

// A product reads nothing but its two matrices and writes nothing but its
// results. No result tells whether it does, and a card need not fail over
// a read behind a piece (card.h). But where the memory of the card is
// memory of this process, a program that touches memory that the process
// may not touch ends it. So there the two matrices and the results lie in
// memory of the tests, between pages that may not be touched: up against
// those behind them, and then against those before them. The numbers of
// vectors are such that a block has threads without a vector, without a
// record of vectors, and with all of them.
static void test_card_fenced(struct card *card)
{
    static const size_t cases[][3] = {{1, 1, 64},    {32, 16, 128}, {65, 40, 192},
                                      {96, 17, 128}, {64, 1, 128},  {40, 33, 192},
                                      {33, 65, 64},  {129, 97, 64}, {64, 64, 128}};

    for (size_t c = 0; c < COUNT(cases); c++) {
        const struct nvfp4 *const a =
            draw_matrix(&first, (uint8_t)(200 + 2 * c), cases[c][0], cases[c][2]);
        const struct nvfp4 *const b =
            draw_matrix(&second, (uint8_t)(201 + 2 * c), cases[c][1], cases[c][2]);
        const size_t count = a->rows * b->rows;
        // The two matrices on a card, the sums and the floats.
        const size_t bytes[4] = {nvfp4_card_bytes(a->rows, a->length),
                                 nvfp4_card_bytes(b->rows, b->length), count * sizeof(int64_t),
                                 count * sizeof(float)};
        struct nvfp4_card on_a = {0};
        struct nvfp4_card on_b = {0};

        nvfp4_sums(wide_sums, a, b);
        nvfp4_product(wide_product, a, b);
        if (!card_allocate(card, &on_a.memory, bytes[0]) ||
            !card_allocate(card, &on_b.memory, bytes[1])) {
            CHECK(false);
            return;
        }
        CHECK(nvfp4_card_put(card, &on_a, a) && nvfp4_card_put(card, &on_b, b));
        for (size_t before = 0; before < 2; before++) {
            uint8_t *spans[4];
            uint8_t *at[4];
            size_t lens[4];

            for (size_t i = 0; i < 4; i++) {
                uint8_t byte;

                spans[i] = check_fenced(bytes[i], &lens[i]);
                at[i] = before != 0 ? spans[i] : spans[i] + lens[i] - bytes[i];
                // The process reads the first byte and the last, and none
                // on either side.
                CHECK(check_peek(&byte, (uintptr_t)spans[i], 1) &&
                      check_peek(&byte, (uintptr_t)spans[i] + lens[i] - 1, 1));
                CHECK(!check_peek(&byte, (uintptr_t)spans[i] - 1, 1) &&
                      !check_peek(&byte, (uintptr_t)spans[i] + lens[i], 1));
            }
            // The records of the matrices, as the card holds them.
            CHECK(card_read(card, at[0], on_a.memory, bytes[0]));
            CHECK(card_read(card, at[1], on_b.memory, bytes[1]));
            struct nvfp4_card fenced_a = on_a;
            struct nvfp4_card fenced_b = on_b;

            fenced_a.memory = (struct card_memory){(uintptr_t)at[0], bytes[0]};
            fenced_b.memory = (struct card_memory){(uintptr_t)at[1], bytes[1]};
            CHECK(nvfp4_card_sums(card, (struct card_memory){(uintptr_t)at[2], bytes[2]},
                                  &fenced_a, &fenced_b));
            CHECK(nvfp4_card_product(card, (struct card_memory){(uintptr_t)at[3], bytes[3]},
                                     &fenced_a, &fenced_b));
            CHECK(card_wait(card));
            CHECK(memcmp(at[2], wide_sums, bytes[2]) == 0);
            CHECK(memcmp(at[3], wide_product, bytes[3]) == 0);
            for (size_t i = 0; i < 4; i++) {
                check_unfenced(spans[i], lens[i]);
            }
        }
        card_free(card, on_b.memory);
        card_free(card, on_a.memory);
    }
    CHECK(card->failure == 0);
}

// The calls on a card that are refused, and those that a card which has
// failed is to answer with false. Neither reaches the driver, so they are
// made with a card that is none, and on a machine without one.
struct on_card {
    struct card card;
    struct nvfp4 matrix;
    struct nvfp4_card a;
    struct nvfp4_card b;
    struct card_memory out;
};

static void run_card_put(void *argument)
{
    struct on_card *const on = argument;

    if (nvfp4_card_put(&on->card, &on->a, &on->matrix)) {
        abort();
    }
}

static void run_card_get(void *argument)
{
    struct on_card *const on = argument;

    if (nvfp4_card_get(&on->card, &on->matrix, &on->a)) {
        abort();
    }
}

static void run_card_sums(void *argument)
{
    struct on_card *const on = argument;

    if (nvfp4_card_sums(&on->card, on->out, &on->a, &on->b)) {
        abort();
    }
}

static void run_card_product(void *argument)
{
    struct on_card *const on = argument;

    if (nvfp4_card_product(&on->card, on->out, &on->a, &on->b)) {
        abort();
    }
}

static void test_card_refused(void)
{
    enum : size_t { A_ROWS = 33, B_ROWS = 5, LENGTH = 128, SUMS = A_ROWS * B_ROWS };
    const struct nvfp4 *const matrix = draw_matrix(&first, 23, A_ROWS, LENGTH);
    struct on_card on = {
        .card = {.failure = 1, .threads = CARD_THREADS},
        .matrix = *matrix,
        .a = {{4096, nvfp4_card_bytes(A_ROWS, LENGTH)}, A_ROWS, LENGTH, 0},
        .b = {{1 << 20, nvfp4_card_bytes(B_ROWS, LENGTH)}, B_ROWS, LENGTH, 0},
        .out = {1 << 21, SUMS * sizeof(int64_t)},
    };

    // A card takes 64 vectors of the 33, and of each the bytes of a vector.
    static_assert(NVFP4_CARD_VECTORS == 32);
    CHECK(nvfp4_card_bytes(A_ROWS, LENGTH) == 64 * (LENGTH / 2 + LENGTH / NVFP4_BLOCK));
    CHECK(nvfp4_card_bytes(32, LENGTH) == 32 * (LENGTH / 2 + LENGTH / NVFP4_BLOCK));
    CHECK(nvfp4_card_bytes(1, LENGTH) == 32 * (LENGTH / 2 + LENGTH / NVFP4_BLOCK));
    CHECK(nvfp4_card_bytes(0, LENGTH) == 0 && nvfp4_card_bytes(7, 0) == 0);

    // A matrix for memory that is a byte too small for it, and one that is
    // not valid. A card that has failed takes none, and the place of the
    // matrix on the card stays as it was: not a matrix without vectors
    // either, or one of vectors without elements, for which nothing would
    // be written to the card.
    CHECK(!check_aborts(run_card_put, &on));
    on.a.memory.bytes--;
    CHECK(check_aborts(run_card_put, &on));
    on.a.memory.bytes++;
    first.scales[5] = NVFP4_SCALE_MAX + 1;
    CHECK(check_aborts(run_card_put, &on));
    first.scales[5] = 0;
    on.a.rows = on.a.length = 7;
    on.a.exponent = 9;
    CHECK(!nvfp4_card_put(&on.card, &on.a, &on.matrix));
    on.matrix.rows = 0;
    CHECK(!nvfp4_card_put(&on.card, &on.a, &on.matrix));
    on.matrix.rows = A_ROWS;
    on.matrix.length = 0;
    CHECK(!nvfp4_card_put(&on.card, &on.a, &on.matrix));
    on.matrix.length = LENGTH;
    CHECK(on.a.rows == 7 && on.a.length == 7 && on.a.exponent == 9);
    on.a.rows = A_ROWS;
    on.a.length = LENGTH;

    // A matrix of other sizes than the one on the card. Nothing comes from
    // a card that has failed, and no matrix without records either.
    struct nvfp4 *const back = shape(&third, A_ROWS, LENGTH);

    back->exponent = 11;
    on.matrix = *back;
    CHECK(!check_aborts(run_card_get, &on));
    on.matrix.rows = A_ROWS - 1;
    CHECK(check_aborts(run_card_get, &on));
    on.matrix.rows = A_ROWS;
    on.matrix.length = LENGTH - NVFP4_GROUP;
    CHECK(check_aborts(run_card_get, &on));
    on.matrix.length = LENGTH;
    CHECK(!nvfp4_card_get(&on.card, &on.matrix, &on.a));
    on.matrix.rows = on.a.rows = 0;
    CHECK(!nvfp4_card_get(&on.card, &on.matrix, &on.a));
    on.matrix.rows = on.a.rows = A_ROWS;
    on.matrix.length = on.a.length = 0;
    CHECK(!nvfp4_card_get(&on.card, &on.matrix, &on.a));
    on.matrix.length = on.a.length = LENGTH;
    CHECK(on.matrix.exponent == 11);
    CHECK(all_bytes(third.elements, sizeof third.elements, UNWRITTEN) &&
          all_bytes(third.scales, sizeof third.scales, UNWRITTEN));

    // Vectors of two lengths; a matrix in memory that is a byte too small
    // for it; memory that is too small for the sums by a byte, and memory
    // at an address that numbers of their size do not lie at.
    CHECK(!check_aborts(run_card_sums, &on));
    on.b.length = LENGTH - NVFP4_GROUP;
    CHECK(check_aborts(run_card_sums, &on));
    CHECK(check_aborts(run_card_product, &on));
    on.b.length = LENGTH;
    on.a.memory.bytes--;
    CHECK(check_aborts(run_card_sums, &on));
    CHECK(check_aborts(run_card_product, &on));
    on.a.memory.bytes++;
    on.b.memory.bytes--;
    CHECK(check_aborts(run_card_sums, &on));
    CHECK(check_aborts(run_card_product, &on));
    on.b.memory.bytes++;
    on.out.bytes = SUMS * sizeof(int64_t) - 1;
    CHECK(check_aborts(run_card_sums, &on));
    on.out.bytes = SUMS * sizeof(float);
    CHECK(check_aborts(run_card_sums, &on));
    CHECK(!check_aborts(run_card_product, &on));
    on.out.bytes--;
    CHECK(check_aborts(run_card_product, &on));
    on.out.bytes = SUMS * sizeof(int64_t);
    on.out.address += 4;
    CHECK(check_aborts(run_card_sums, &on));
    CHECK(!check_aborts(run_card_product, &on));
    on.out.address -= 2;
    CHECK(check_aborts(run_card_product, &on));
    on.out.address -= 2;

    // No sums: they need no memory.
    on.out = (struct card_memory){1 << 21, 0};
    on.a.rows = 0;
    CHECK(!check_aborts(run_card_sums, &on));
    CHECK(!check_aborts(run_card_product, &on));
    on.a.rows = A_ROWS;
    on.b.rows = 0;
    CHECK(!check_aborts(run_card_sums, &on));
    CHECK(!check_aborts(run_card_product, &on));

    // More vectors than a card runs blocks for: 46340 blocks either way
    // are fewer than CARD_BLOCKS, and so are 46341 by 46340. A block takes
    // 64 vectors of the first matrix, and of the second 32 on a card of
    // the PTX kind and 64 on one of the other, in either shape of its
    // program.
    static const struct {
        enum card_kind kind;
        uint32_t maker;
        size_t along;
    } blocks[] = {{CARD_PTX, CARD_NVIDIA, 32}, {CARD_SPIRV, CARD_NVIDIA, 64}, {CARD_SPIRV, 1, 64}};

    static_assert(CARD_BLOCKS == 2147483647 && NVFP4_CARD_ROWS_MAX == 4294967232);
    on.out = (struct card_memory){1 << 21, SIZE_MAX / 2};
    on.a.memory.bytes = on.b.memory.bytes = SIZE_MAX / 2;
    for (size_t c = 0; c < COUNT(blocks); c++) {
        const size_t along = blocks[c].along;

        on.card.kind = blocks[c].kind;
        on.card.maker = blocks[c].maker;
        on.a.rows = 46341 * 64;
        on.b.rows = 46340 * along;
        CHECK(!check_aborts(run_card_sums, &on));
        on.a.rows = 46340 * 64;
        on.b.rows = 46341 * along;
        CHECK(!check_aborts(run_card_product, &on));
        on.a.rows = 46341 * 64;
        CHECK(check_aborts(run_card_sums, &on));
        CHECK(check_aborts(run_card_product, &on));
        on.a.rows = 46341 * 64 - 63;
        CHECK(check_aborts(run_card_sums, &on));
        on.a.rows = 46340 * 64 + 1;
        on.b.rows = 46340 * along + 1;
        CHECK(check_aborts(run_card_product, &on));

        // A vector more than a card numbers, in either matrix.
        on.a.rows = 4294967232;
        on.b.rows = 1;
        CHECK(!check_aborts(run_card_sums, &on));
        on.a.rows++;
        CHECK(check_aborts(run_card_sums, &on));
        CHECK(check_aborts(run_card_product, &on));
        on.a.rows = 1;
        on.b.rows = 4294967232;
        CHECK(!check_aborts(run_card_product, &on));
        on.b.rows++;
        CHECK(check_aborts(run_card_sums, &on));
        CHECK(check_aborts(run_card_product, &on));
    }
}

#if defined(__OPTIMIZE__) && !defined(__SANITIZE_ADDRESS__)

// The stack that the functions for a card take themselves, which nvfp4.h
// puts below 32 KiB. A card that has failed shows it: they do their own
// work up to the first call of the card, which does nothing then, and no
// driver takes part of the stack that is measured.
static void test_card_stack(void)
{
    enum : size_t { A_ROWS = 65, B_ROWS = 33, LENGTH = 1088, MOST = 32 * 1024 };
    struct on_card on = {
        .card = {.failure = 1, .threads = CARD_THREADS},
        .matrix = *draw_matrix(&first, 24, A_ROWS, LENGTH),
        .a = {{4096, nvfp4_card_bytes(A_ROWS, LENGTH)}, A_ROWS, LENGTH, 0},
        .b = {{1 << 20, nvfp4_card_bytes(B_ROWS, LENGTH)}, B_ROWS, LENGTH, 0},
        .out = {1 << 22, A_ROWS * B_ROWS * sizeof(int64_t)},
    };

    CHECK(check_stack(run_card_put, &on).len < MOST);
    CHECK(check_stack(run_card_get, &on).len < MOST);
    CHECK(check_stack(run_card_sums, &on).len < MOST);
    CHECK(check_stack(run_card_product, &on).len < MOST);
}

#endif

static void test_cards(void)
{
    const size_t count = check_cards();

    test_card_refused();
#if defined(__OPTIMIZE__) && !defined(__SANITIZE_ADDRESS__)
    test_card_stack();
#endif
    if (count == 0) {
        printf("skip nvfp4 on a card: there is none to test with\n");
    }
    for (size_t index = 0; index < count; index++) {
        struct card card;

        // Whether a card is to open is for the tests of the cards to say.
        if (!card_open(&card, index)) {
            printf("skip nvfp4 on card %zu: its driver does not give it out\n", index);
            continue;
        }
        // The program in SPIR-V has two shapes, and a card runs the one
        // that suits its maker (vulkan/nvfp4.c). Here a card of that kind
        // runs both: it is made out to be of a maker that gets the other.
        // And a card with fewer threads to a block than the one shape
        // takes runs the other, whoever made it.
        const uint32_t maker = card.maker;
        const size_t threads = card.threads;
        const size_t shapes = card.kind == CARD_SPIRV && threads >= 256 ? 2 : 1;
        const bool here = card_here(&card);

        for (size_t s = 0; s < shapes; s++) {
            if (s == 1) {
                card.maker = maker == CARD_NVIDIA ? CARD_NVIDIA + 1 : CARD_NVIDIA;
            }
            test_card_products(&card);
            test_card_largest(&card);
            test_card_single(&card);
            test_card_pairs(&card);
            test_card_shapes(&card);
            test_card_exponents(&card);
            test_card_empty(&card);
            test_card_far(&card);
            if (here) {
                test_card_fenced(&card);
            }
        }
        if (card.kind == CARD_SPIRV) {
            card.maker = CARD_NVIDIA + 1;
            card.threads = 128;
            test_card_products(&card);
        }
        card.maker = maker;
        card.threads = threads;
        CHECK(card.failure == 0);
        card_close(&card);
    }
}

void test_nvfp4(void)
{
    test_made();
    test_drawn();
    test_swept();
    test_random_made();
    test_random_drawn();
    test_random_swept();
    test_random_mean();
    test_transposable_made();
    test_transposable_drawn();
    test_transposable();
    test_values();
    test_float();
    test_products();
    test_largest();
    test_shapes();
    test_valid();
    test_refused();
    test_empty();
    test_fenced();
#if defined(__OPTIMIZE__) && !defined(__SANITIZE_ADDRESS__)
    test_stack();
#endif
    test_cards();
}
