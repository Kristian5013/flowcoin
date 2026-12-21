// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "nvfp4.h"

#include "bytes.h"
#include "check.h"
#include "cpu.h"
#include "keccak.h"
#include "nvfp4_vectors.h"
#include "suites.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

// The numbers of the format.
static_assert(NVFP4_BLOCK == 16 && NVFP4_GROUP == 64 && NVFP4_LENGTH_MAX == 524288);
static_assert(NVFP4_EXPONENT_MIN == -48 && NVFP4_EXPONENT_MAX == 40 && NVFP4_SCALE_MAX == 126);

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
    // The bytes that a matrix or a list of floats is drawn from.
    STREAM_MAX = 1 + 5 * (ELEMENTS_MAX / NVFP4_GROUP) + ELEMENTS_MAX / 2,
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
// At a multiple of the size of any vector register, so that the float
// after the first is at none.
static alignas(64) float floats[ELEMENTS_MAX + GUARD];
static int64_t sums[ROWS_MAX * ROWS_MAX + GUARD];
static int64_t sums_again[ROWS_MAX * ROWS_MAX + GUARD];
static float product[ROWS_MAX * ROWS_MAX + GUARD];
static uint8_t stream[STREAM_MAX];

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

// Floats as nvfp4_vectors.h describes them.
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

// A matrix as nvfp4_vectors.h describes it.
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

// The digests that nvfp4_vectors.h gives: of bytes, of floats as four
// bytes each and of integers as eight, the lowest byte first.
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

// The floats that nvfp4_vectors.h describes as lying on the lines of the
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

// Numbers of vectors and lengths around the sizes that the code works in.
// The sums of a product are those of its vectors taken two at a time, and
// they are the sums of the portable code.
static void test_shapes(void)
{
    static const size_t rows[] = {1, 2, 3, 4, 5, 7, 15, 16, 17, 31, 32, 33, 40};
    static const size_t lengths[] = {64, 128, 192, 256, 448, 512, 576, 1024, 1088};
    const unsigned features = cpu_features();
    uint8_t number = 20;

    static_assert(20 + 2 * COUNT(lengths) * COUNT(rows) <= 256);
    for (size_t l = 0; l < COUNT(lengths); l++) {
        for (size_t r = 0; r < COUNT(rows); r++) {
            const size_t a_rows = rows[r];
            const size_t b_rows = rows[(r + l + 3) % COUNT(rows)];
            struct exact a = exact_copy(draw_matrix(&first, number++, a_rows, lengths[l]));
            struct exact b = exact_copy(draw_matrix(&first, number++, b_rows, lengths[l]));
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
    draw_floats(floats, 17 * 1088, 9, 110, 30, 16);
    CHECK(check_stack(run_quantize, &matrices[0]).len < MOST);
}

#endif

void test_nvfp4(void)
{
    test_made();
    test_drawn();
    test_swept();
    test_values();
    test_float();
    test_products();
    test_largest();
    test_shapes();
    test_valid();
    test_refused();
    test_empty();
#if defined(__OPTIMIZE__) && !defined(__SANITIZE_ADDRESS__)
    test_stack();
#endif
}
