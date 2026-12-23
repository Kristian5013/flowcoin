// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Tests of the parts of model.c, which nothing outside that file can
// call. The answers of the whole way forward say that the parts work
// together; here each is held against what it is for: where the arrays of
// a run lie and that none of them reaches into the next, a block with
// every array in memory of its own, a second term against the difference
// that the processor computes in doubles, a product of terms against the
// sums of the processor in the order that model.h gives, and the copies
// of a head against the places that they are to take.
//
// So this file is model.c with tests after it. The functions that model.c
// offers are renamed here, to leave the names to the core that the other
// tests call.
#define model_shape_valid model_parts_shape_valid
#define model_valid model_parts_valid
#define model_forward_bytes model_parts_forward_bytes
#define model_forward model_parts_forward

#include "engine/model.c"

#include "crypto/keccak.h"
#include "test/check.h"
#include "test/suites.h"

#include <stdlib.h>

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

enum : uint8_t { UNWRITTEN = 0x5c };

static uint32_t bits_of(float value)
{
    uint32_t bits;

    memcpy(&bits, &value, sizeof bits);
    return bits;
}

// Memory of the tests, which is there or the tests end.
static void *taken(size_t bytes)
{
    void *const memory = malloc(bytes);

    if (memory == nullptr) {
        abort();
    }
    return memory;
}

// Floats that are the same in every run: whole numbers of 16 bits from
// SHAKE256 over a label and a byte, with a sign, times a power of two that
// goes through `sizes` of them from 2^-23 on, 64 floats at each.
static void draw(float *values, size_t count, uint8_t number, size_t sizes)
{
    static const char label[] = "FlowCoin model test parts";
    uint8_t *const stream = taken(2 * count);
    uint8_t input[sizeof label];

    memcpy(input, label, sizeof label - 1);
    input[sizeof label - 1] = number;
    shake256(stream, 2 * count, input, sizeof input);
    for (size_t i = 0; i < count; i++) {
        const int whole = (int)((uint32_t)stream[2 * i] | (uint32_t)stream[2 * i + 1] << 8);

        values[i] = (float)(whole - 32768) * (0x1p-23f * (float)(1u << (i / 64 % sizes)));
    }
    free(stream);
}

// The sizes that are given and those that are not.
static void test_sizes(void)
{
    CHECK(model_size_valid(64, 64) && model_size_valid(128, 192) && model_size_valid(192, 192));
    CHECK(!model_size_valid(0, 64) && !model_size_valid(65, 128) && !model_size_valid(63, 128));
    CHECK(!model_size_valid(128, 64) && !model_size_valid(256, 192));
    CHECK(model_larger(3, 5) == 5 && model_larger(5, 3) == 5 && model_larger(4, 4) == 4);
    CHECK(model_run_valid(1, 64) && model_run_valid(8192, 64) && model_run_valid(1, 524288));
    CHECK(model_run_valid(2, 262144) && !model_run_valid(3, 262144));
    CHECK(!model_run_valid(0, 64) && !model_run_valid(1, 0) && !model_run_valid(1, 100));
    CHECK(!model_run_valid(8193, 64) && !model_run_valid(1, 524288 + 64));
    // Sequences whose places are a number of fewer bits.
    CHECK(!model_run_valid(SIZE_MAX / 64 + 2, 64) && !model_run_valid(SIZE_MAX, 128));
}

// Memory is given out in the order in which it is asked for, each piece
// at a multiple of 64 bytes, and without memory the pieces are counted.
static void test_take(void)
{
    static uint8_t bytes[16384];
    struct model_memory memory = {bytes, 0};
    struct model_memory none = {nullptr, 0};
    struct nvfp4 terms[MODEL_TERMS_MAX] = {{.rows = 7}, {.rows = 7}};

    CHECK(model_take(&memory, 1) == bytes && memory.taken == 64);
    CHECK(model_take(&memory, 64) == bytes + 64 && memory.taken == 128);
    CHECK(model_take(&memory, 0) == bytes + 128 && memory.taken == 128);
    CHECK(model_take(&memory, 65) == bytes + 128 && memory.taken == 256);
    CHECK(model_take_floats(&memory, 17) == (float *)(void *)(bytes + 256) && memory.taken == 384);
    CHECK(model_take(&none, 100) == nullptr && none.taken == 128);
    CHECK(model_take_floats(&none, 16) == nullptr && none.taken == 192);

    // The matrices of a place: their two arrays each, of the sizes that
    // the format gives them, and no more matrices than terms.
    memory = (struct model_memory){bytes, 0};
    model_take_terms(&memory, terms, 1, 64, 128);
    CHECK(terms[0].rows == 64 && terms[0].length == 128 && terms[1].rows == 7);
    CHECK(terms[0].elements == bytes && terms[0].scales == bytes + 4096 && memory.taken == 4608);
    memory = (struct model_memory){bytes, 64};
    model_take_terms(&memory, terms, 2, 128, 64);
    CHECK(terms[0].rows == 128 && terms[0].length == 64);
    CHECK(terms[1].rows == 128 && terms[1].length == 64);
    CHECK(terms[0].elements == bytes + 64 && terms[0].scales == bytes + 64 + 4096);
    CHECK(terms[1].elements == bytes + 64 + 4608 && terms[1].scales == bytes + 64 + 8704);
    CHECK(memory.taken == 64 + 2 * 4608);
}

// An array of a run: where it lies and how many bytes it is to have.
struct span {
    const uint8_t *at;
    size_t bytes;
};

static size_t span_floats(struct span *spans, size_t count, const float *at, size_t floats)
{
    spans[count] = (struct span){(const uint8_t *)(const void *)at, floats * sizeof(float)};
    return count + 1;
}

static size_t span_terms(struct span *spans, size_t count, const struct nvfp4 *terms,
                         size_t terms_count, size_t rows, size_t length, bool *right)
{
    for (size_t term = 0; term < terms_count; term++) {
        *right &= terms[term].rows == rows && terms[term].length == length;
        spans[count++] = (struct span){terms[term].elements, rows * length / 2};
        spans[count++] = (struct span){terms[term].scales, rows * length / 16};
    }
    return count;
}

// What the spare floats of a run are to have room for, by the kinds that
// have two terms: the largest product with more terms than one, and the
// largest place with a second term. Written out here from the steps of
// model.h.
enum size_kind { NONE, WIDE, HIDDEN, SQUARE, HEAD, TOKENS };

static const struct {
    enum size_kind product;
    enum size_kind place;
} needs[MODEL_KINDS] = {
    [MODEL_EMBEDDING] = {NONE, NONE},   [MODEL_QUERY] = {WIDE, NONE},
    [MODEL_KEY] = {WIDE, NONE},         [MODEL_VALUE] = {WIDE, NONE},
    [MODEL_READ] = {WIDE, NONE},        [MODEL_FIRST] = {HIDDEN, NONE},
    [MODEL_SECOND] = {WIDE, NONE},      [MODEL_OUTPUT] = {TOKENS, NONE},
    [MODEL_GIVEN] = {WIDE, WIDE},       [MODEL_QUERIES] = {SQUARE, HEAD},
    [MODEL_KEYS] = {SQUARE, HEAD},      [MODEL_SHARES] = {HEAD, SQUARE},
    [MODEL_VALUES] = {HEAD, HEAD},      [MODEL_READING] = {WIDE, WIDE},
    [MODEL_GIVEN_AGAIN] = {HIDDEN, WIDE}, [MODEL_SQUARES] = {WIDE, HIDDEN},
    [MODEL_GIVEN_LAST] = {TOKENS, WIDE},
};

// The floats that the arrays of a run have, by their kinds, and its spare
// floats.
struct sizes {
    size_t of[TOKENS + 1];
    size_t spare;
};

static struct sizes sizes_of(const struct model_shape *shape, size_t sequences, size_t context)
{
    const size_t places = sequences * context;
    struct sizes sizes = {
        .of = {
            [NONE] = 0,
            [WIDE] = places * shape->width,
            [HIDDEN] = places * shape->hidden,
            [SQUARE] = context * context,
            [HEAD] = context * MODEL_HEAD,
            [TOKENS] = places * shape->tokens,
        },
    };

    for (size_t kind = 0; kind < MODEL_KINDS; kind++) {
        const size_t product = sizes.of[needs[kind].product];
        const size_t place = sizes.of[needs[kind].place];

        if (shape->terms[kind] > 1) {
            sizes.spare = product > sizes.spare ? product : sizes.spare;
            sizes.spare = place > sizes.spare ? place : sizes.spare;
        }
    }
    return sizes;
}

// The arrays of a run of a shape: each of the size that the steps of
// model.h take, at a multiple of 64 bytes, within the bytes that are
// counted, and none in another.
static void check_laid(const struct model_shape *shape, size_t sequences, size_t context)
{
    const size_t places = sequences * context;
    const struct sizes all = sizes_of(shape, sequences, context);
    const size_t *const sizes = all.of;
    const size_t spare = all.spare;
    const size_t bytes = model_forward_bytes(shape, sequences, context);
    uint8_t *const memory = taken(bytes);
    const uint8_t *const terms = shape->terms;
    struct model_space space;
    struct model_space counted;
    struct span spans[64];
    size_t count = 0;
    bool right = true;

    memset(&space, UNWRITTEN, sizeof space);
    memset(&counted, UNWRITTEN, sizeof counted);
    CHECK(model_lay(&space, shape, sequences, context, memory) == bytes);
    CHECK(model_lay(&counted, shape, sequences, context, nullptr) == bytes);
    count = span_floats(spans, count, space.given, sizes[WIDE]);
    count = span_floats(spans, count, space.queries, sizes[WIDE]);
    count = span_floats(spans, count, space.keys, sizes[WIDE]);
    count = span_floats(spans, count, space.values, sizes[WIDE]);
    count = span_floats(spans, count, space.reading, sizes[WIDE]);
    count = span_floats(spans, count, space.between, sizes[WIDE]);
    count = span_floats(spans, count, space.given_again, sizes[WIDE]);
    count = span_floats(spans, count, space.added, sizes[WIDE]);
    count = span_floats(spans, count, space.hidden, sizes[HIDDEN]);
    count = span_floats(spans, count, space.squares, sizes[HIDDEN]);
    count = span_floats(spans, count, space.head_queries, sizes[HEAD]);
    count = span_floats(spans, count, space.head_keys, sizes[HEAD]);
    count = span_floats(spans, count, space.head_values, sizes[HEAD]);
    count = span_floats(spans, count, space.head_reading, sizes[HEAD]);
    count = span_floats(spans, count, space.scores, sizes[SQUARE]);
    count = span_floats(spans, count, space.row, shape->width);
    count = span_floats(spans, count, space.spare, spare);
    count = span_terms(spans, count, space.given_terms, terms[MODEL_GIVEN], places, shape->width,
                       &right);
    count = span_terms(spans, count, space.queries_terms, terms[MODEL_QUERIES], context,
                       MODEL_HEAD, &right);
    count = span_terms(spans, count, space.keys_terms, terms[MODEL_KEYS], context, MODEL_HEAD,
                       &right);
    count = span_terms(spans, count, space.shares_terms, terms[MODEL_SHARES], context, context,
                       &right);
    count = span_terms(spans, count, space.values_terms, terms[MODEL_VALUES], context,
                       MODEL_HEAD, &right);
    count = span_terms(spans, count, space.across_terms, terms[MODEL_VALUES], MODEL_HEAD,
                       context, &right);
    count = span_terms(spans, count, space.reading_terms, terms[MODEL_READING], places,
                       shape->width, &right);
    count = span_terms(spans, count, space.given_again_terms, terms[MODEL_GIVEN_AGAIN], places,
                       shape->width, &right);
    count = span_terms(spans, count, space.squares_terms, terms[MODEL_SQUARES], places,
                       shape->hidden, &right);
    count = span_terms(spans, count, space.given_last_terms, terms[MODEL_GIVEN_LAST], places,
                       shape->width, &right);
    assert(count <= COUNT(spans));
    CHECK(right);

    // The arrays lie one after another, in the order in which they were
    // asked for here: each begins no earlier than the one before it ends,
    // and the last ends within the memory.
    right = spans[0].at == memory;
    for (size_t i = 0; i < count; i++) {
        const uint8_t *const end = i + 1 < count ? spans[i + 1].at : memory + bytes;

        right &= (size_t)(spans[i].at - memory) % 64 == 0;
        right &= spans[i].at >= memory && spans[i].at + spans[i].bytes <= end;
        // No more than the 63 bytes that bring the next to its place are
        // left between two.
        right &= (size_t)(end - spans[i].at) < spans[i].bytes + 64;
    }
    CHECK(right);
    free(memory);
}

static void test_laid(void)
{
    // Sizes that all differ: of the arrays for the places, for what is
    // between the two matrices, for a head, for the scores of a head and
    // for those of the tokens.
    struct model_shape shape = {.tokens = 448, .width = 128, .hidden = 320, .blocks = 3};

    // And sizes in another order: there what is between the two matrices
    // and the scores of the tokens take less than the vectors, here more.
    const struct model_shape other = {.tokens = 64, .width = 192, .hidden = 64, .blocks = 1};
    struct model_shape smallest = other;

    // One term for every kind, two for every kind, and two for one kind
    // at a time, which no other kind is to be taken for.
    for (size_t two = 0; two <= MODEL_KINDS + 1; two++) {
        for (size_t kind = 0; kind < MODEL_KINDS; kind++) {
            shape.terms[kind] = (uint8_t)(two == MODEL_KINDS + 1 || two == kind ? 2 : 1);
        }
        check_laid(&shape, 2, 192);
        memcpy(smallest.terms, shape.terms, sizeof smallest.terms);
        check_laid(&smallest, 5, 128);
        check_laid(&smallest, 1, 64);
    }
    // The smallest shape.
    smallest.width = 64;
    check_laid(&smallest, 1, 64);
}

enum : size_t { ROWS = 128, LENGTH = 192, FLOATS = ROWS * LENGTH };

// A matrix of ROWS vectors of LENGTH, in memory of its own, with a byte
// before and after each of its arrays that nothing is to write.
static struct nvfp4 fresh_matrix(size_t rows, size_t length)
{
    uint8_t *const elements = taken(nvfp4_elements_bytes(rows, length) + 2);
    uint8_t *const scales = taken(nvfp4_scales_bytes(rows, length) + 2);

    memset(elements, UNWRITTEN, nvfp4_elements_bytes(rows, length) + 2);
    memset(scales, UNWRITTEN, nvfp4_scales_bytes(rows, length) + 2);
    return (struct nvfp4){
        .elements = elements + 1, .scales = scales + 1, .rows = rows, .length = length};
}

static bool matrix_kept(const struct nvfp4 *matrix)
{
    const size_t elements = nvfp4_elements_bytes(matrix->rows, matrix->length);
    const size_t scales = nvfp4_scales_bytes(matrix->rows, matrix->length);

    return matrix->elements[-1] == UNWRITTEN && matrix->elements[elements] == UNWRITTEN &&
           matrix->scales[-1] == UNWRITTEN && matrix->scales[scales] == UNWRITTEN;
}

static void free_matrix(struct nvfp4 *matrix)
{
    free(matrix->elements - 1);
    free(matrix->scales - 1);
}

static bool same_matrix(const struct nvfp4 *a, const struct nvfp4 *b)
{
    return a->rows == b->rows && a->length == b->length && a->exponent == b->exponent &&
           memcmp(a->elements, b->elements, nvfp4_elements_bytes(a->rows, a->length)) == 0 &&
           memcmp(a->scales, b->scales, nvfp4_scales_bytes(a->rows, a->length)) == 0;
}

// The terms of a place.
static void test_quantize(void)
{
    float *const values = taken(FLOATS * sizeof(float));
    float *const rest = taken((FLOATS + 1) * sizeof(float));
    float *const first_values = taken(FLOATS * sizeof(float));
    float *const second_values = taken(FLOATS * sizeof(float));
    float *const left = taken(FLOATS * sizeof(float));
    struct nvfp4 terms[2] = {fresh_matrix(ROWS, LENGTH), fresh_matrix(ROWS, LENGTH)};
    struct nvfp4 nearest = fresh_matrix(ROWS, LENGTH);
    struct nvfp4 of_rest = fresh_matrix(ROWS, LENGTH);

    for (uint8_t number = 1; number <= 3; number++) {
        double before = 0;
        double after = 0;
        bool right = true;

        draw(values, FLOATS, number, 16);
        if (number == 3) {
            // Vectors of zeros among the others, and zeros in a vector.
            memset(values + 3 * LENGTH, 0, 70 * LENGTH * sizeof(float));
            values[0] = values[100 * LENGTH + 5] = 0;
        }
        nvfp4_quantize_transposable(&nearest, values);

        // One term is the nearest matrix, and nothing else is written.
        memset(rest, UNWRITTEN, (FLOATS + 1) * sizeof(float));
        memset(terms[0].elements, UNWRITTEN, nvfp4_elements_bytes(ROWS, LENGTH));
        memset(terms[1].elements, UNWRITTEN, nvfp4_elements_bytes(ROWS, LENGTH));
        memset(terms[1].scales, UNWRITTEN, nvfp4_scales_bytes(ROWS, LENGTH));
        terms[1].exponent = 77;
        model_quantize(terms, 1, values, rest);
        CHECK(same_matrix(&terms[0], &nearest) && terms[1].exponent == 77);
        CHECK(all_bytes(terms[1].elements, nvfp4_elements_bytes(ROWS, LENGTH), UNWRITTEN));
        CHECK(all_bytes(terms[1].scales, nvfp4_scales_bytes(ROWS, LENGTH), UNWRITTEN));
        CHECK(all_bytes((const uint8_t *)(const void *)rest, (FLOATS + 1) * sizeof(float),
                        UNWRITTEN));

        // Two terms: the first is that matrix again, and the second the
        // nearest matrix of what the first leaves, which is exact as a
        // double and which the processor rounds to a float as float32.h
        // does. Nothing is written beyond the floats of the place.
        memset(terms[0].elements, UNWRITTEN, nvfp4_elements_bytes(ROWS, LENGTH));
        model_quantize(terms, 2, values, rest);
        CHECK(same_matrix(&terms[0], &nearest));
        CHECK(all_bytes((const uint8_t *)(const void *)(rest + FLOATS), sizeof(float), UNWRITTEN));
        nvfp4_values(first_values, &terms[0]);
        for (size_t i = 0; i < FLOATS; i++) {
            volatile double difference = (double)values[i] - (double)first_values[i];
            volatile float rounded = (float)difference;

            left[i] = rounded;
            right &= bits_of(rest[i]) == bits_of(rounded) || (rounded == 0 && rest[i] == 0);
        }
        CHECK(right);
        nvfp4_quantize_transposable(&of_rest, left);
        CHECK(same_matrix(&terms[1], &of_rest));
        // With the second term the floats are nearer than with the first
        // alone: the squares of what is left come to less than a tenth.
        nvfp4_values(second_values, &terms[1]);
        for (size_t i = 0; i < FLOATS; i++) {
            const double one = (double)values[i] - (double)first_values[i];
            const double both = one - (double)second_values[i];

            before += one * one;
            after += both * both;
        }
        CHECK(before > 0 && after < before / 10);
        CHECK(matrix_kept(&terms[0]) && matrix_kept(&terms[1]));
    }

    // Floats that are all zero: two matrices of zeros.
    memset(values, 0, FLOATS * sizeof(float));
    model_quantize(terms, 2, values, rest);
    nvfp4_values(first_values, &terms[0]);
    nvfp4_values(second_values, &terms[1]);
    CHECK(all_bytes((const uint8_t *)(const void *)first_values, FLOATS * sizeof(float), 0));
    CHECK(all_bytes((const uint8_t *)(const void *)second_values, FLOATS * sizeof(float), 0));

    free_matrix(&terms[0]);
    free_matrix(&terms[1]);
    free_matrix(&nearest);
    free_matrix(&of_rest);
    free(values);
    free(rest);
    free(first_values);
    free(second_values);
    free(left);
}

// The sum of two floats as the processor adds them, which is to the
// nearest float as float32.h adds, for floats that are not at its limits.
static float added(float a, float b)
{
    volatile float sum = a + b;

    return sum;
}

// The product of two places.
static void test_multiply(void)
{
    enum : size_t { A_ROWS = 64, B_ROWS = 128, LONG = 64, SUMS = A_ROWS * B_ROWS };
    float *const values = taken(B_ROWS * LONG * sizeof(float));
    float *const product = taken((SUMS + 1) * sizeof(float));
    float *const other = taken((SUMS + 1) * sizeof(float));
    float *const pairs = taken(4 * SUMS * sizeof(float));
    struct nvfp4 a[2] = {fresh_matrix(A_ROWS, LONG), fresh_matrix(A_ROWS, LONG)};
    struct nvfp4 b[2] = {fresh_matrix(B_ROWS, LONG), fresh_matrix(B_ROWS, LONG)};

    // Four matrices of other floats each, and their four products. The
    // second terms are smaller, as what a first term leaves is: by 2^5 and
    // by 2^9, so that the four products count in four units, their sums
    // are rounded, and the order of the additions shows.
    for (uint8_t i = 0; i < 2; i++) {
        draw(values, A_ROWS * LONG, (uint8_t)(10 + i), 1);
        for (size_t at = 0; at < A_ROWS * LONG; at++) {
            values[at] *= i == 0 ? 1 : 0x1p-5f;
        }
        nvfp4_quantize_transposable(&a[i], values);
        draw(values, B_ROWS * LONG, (uint8_t)(20 + i), 1);
        for (size_t at = 0; at < B_ROWS * LONG; at++) {
            values[at] *= i == 0 ? 1 : 0x1p-9f;
        }
        nvfp4_quantize_transposable(&b[i], values);
    }
    for (size_t pair = 0; pair < 4; pair++) {
        nvfp4_product(pairs + pair * SUMS, &a[pair / 2], &b[pair % 2]);
    }

    for (size_t a_count = 1; a_count <= 2; a_count++) {
        for (size_t b_count = 1; b_count <= 2; b_count++) {
            bool right = true;

            memset(product, UNWRITTEN, (SUMS + 1) * sizeof(float));
            memset(other, UNWRITTEN, (SUMS + 1) * sizeof(float));
            model_multiply(product, other, a, a_count, b, b_count);
            // The pairs in the order of model.h: every term of the second
            // place with one of the first, then with the next.
            for (size_t i = 0; i < SUMS; i++) {
                float sum = pairs[i];

                for (size_t first = 0; first < a_count; first++) {
                    for (size_t second = first == 0 ? 1 : 0; second < b_count; second++) {
                        sum = added(sum, pairs[(2 * first + second) * SUMS + i]);
                    }
                }
                right &= bits_of(product[i]) == bits_of(sum);
            }
            CHECK(right);
            CHECK(all_bytes((const uint8_t *)(const void *)(product + SUMS), sizeof(float),
                            UNWRITTEN));
            // The second array is written only where there is more than
            // one pair, and no further than the product.
            CHECK(all_bytes((const uint8_t *)(const void *)other,
                            (a_count * b_count == 1 ? SUMS + 1 : 0) * sizeof(float), UNWRITTEN));
            CHECK(all_bytes((const uint8_t *)(const void *)(other + SUMS), sizeof(float),
                            UNWRITTEN));
        }
    }
    // The four products differ, and so do some of the sums by the order of
    // the pairs: a product of the wrong terms or in another order is seen.
    CHECK(memcmp(pairs + SUMS, pairs + 2 * SUMS, SUMS * sizeof(float)) != 0);
    {
        size_t differ = 0;

        for (size_t i = 0; i < SUMS; i++) {
            const float order = added(added(added(pairs[i], pairs[SUMS + i]), pairs[2 * SUMS + i]),
                                      pairs[3 * SUMS + i]);
            const float other_order = added(
                added(added(pairs[i], pairs[2 * SUMS + i]), pairs[SUMS + i]), pairs[3 * SUMS + i]);

            differ += bits_of(order) != bits_of(other_order) ? 1 : 0;
        }
        CHECK(differ >= 8);
    }

    for (size_t i = 0; i < 2; i++) {
        CHECK(matrix_kept(&a[i]) && matrix_kept(&b[i]));
        free_matrix(&a[i]);
        free_matrix(&b[i]);
    }
    free(values);
    free(product);
    free(other);
    free(pairs);
}

// Memory of its own for an array, followed by bytes that nothing is to
// write.
enum : size_t { OWNED_MAX = 96, AFTER = 256 };

static struct span owned[OWNED_MAX];
static size_t owned_count;

static void *own(size_t bytes)
{
    uint8_t *const at = taken(bytes + AFTER);

    assert(owned_count < OWNED_MAX);
    memset(at, UNWRITTEN, bytes + AFTER);
    owned[owned_count++] = (struct span){at, bytes};
    return at;
}

static void own_terms(struct nvfp4 *terms, size_t count)
{
    for (size_t term = 0; term < count; term++) {
        terms[term].elements = own(nvfp4_elements_bytes(terms[term].rows, terms[term].length));
        terms[term].scales = own(nvfp4_scales_bytes(terms[term].rows, terms[term].length));
    }
}

// Whether the bytes after every such array are as they were, and the end
// of them all.
static bool owned_kept(void)
{
    bool all = true;

    for (size_t i = 0; i < owned_count; i++) {
        all &= all_bytes(owned[i].at + owned[i].bytes, AFTER, UNWRITTEN);
        free((void *)(uintptr_t)owned[i].at);
    }
    owned_count = 0;
    return all;
}

// The terms of a matrix of a model, of drawn floats.
static void make_terms(struct nvfp4 *terms, size_t count, size_t rows, size_t length,
                       uint8_t number, bool embedding)
{
    float *const values = taken(rows * length * sizeof(float));

    for (size_t term = 0; term < count; term++) {
        draw(values, rows * length, (uint8_t)(number + term), 1);
        for (size_t i = 0; i < rows * length; i++) {
            values[i] *= term == 0 ? 0x1p5f : 1;
        }
        terms[term] = fresh_matrix(rows, length);
        if (embedding) {
            nvfp4_quantize(&terms[term], values);
        } else {
            nvfp4_quantize_transposable(&terms[term], values);
        }
    }
    free(values);
}

// A block with every array that it works in in memory of its own, of the
// size that the steps of model.h take: it writes what the block of a
// whole run writes, and nothing after any of the arrays. With the
// sanitizer, which knows where each of them ends, it reads nothing there
// either.
static void test_block(void)
{
    enum : size_t {
        TOKENS_COUNT = 64,
        WIDTH = 128,
        HIDDEN_WIDTH = 192,
        SEQUENCES = 2,
        CONTEXT = 64,
        PLACES = SEQUENCES * CONTEXT,
    };

    for (uint8_t two = 0; two < 2; two++) {
        struct model_shape shape = {
            .tokens = TOKENS_COUNT, .width = WIDTH, .hidden = HIDDEN_WIDTH, .blocks = 1};
        struct model_block block;
        struct model model;
        struct model_space space;
        uint32_t tokens[PLACES];

        for (size_t kind = 0; kind < MODEL_KINDS; kind++) {
            shape.terms[kind] = (uint8_t)(1 + two);
        }
        const size_t count = shape.terms[0];
        const struct sizes sizes = sizes_of(&shape, SEQUENCES, CONTEXT);

        make_terms(block.query, count, WIDTH, WIDTH, 40, false);
        make_terms(block.key, count, WIDTH, WIDTH, 42, false);
        make_terms(block.value, count, WIDTH, WIDTH, 44, false);
        make_terms(block.read, count, WIDTH, WIDTH, 46, false);
        make_terms(block.first, count, HIDDEN_WIDTH, WIDTH, 48, false);
        make_terms(block.second, count, WIDTH, HIDDEN_WIDTH, 50, false);
        model = (struct model){.shape = shape, .blocks = &block};
        make_terms(model.embedding, count, TOKENS_COUNT, WIDTH, 52, true);
        make_terms(model.output, count, TOKENS_COUNT, WIDTH, 54, false);
        for (size_t place = 0; place < PLACES; place++) {
            tokens[place] = (uint32_t)(place * 37 % TOKENS_COUNT);
        }

        // The whole run, in memory that is laid out as a run lays it.
        float *const shares = taken(PLACES * TOKENS_COUNT * sizeof(float));
        float *const vectors = taken(2 * PLACES * WIDTH * sizeof(float));
        void *const memory = taken(model_forward_bytes(&shape, SEQUENCES, CONTEXT));

        CHECK(model_valid(&model));
        model_forward(shares, vectors, &model, tokens, SEQUENCES, CONTEXT, memory);

        // The block alone. The sizes of its matrices are those of a
        // layout that is only counted.
        model_lay(&space, &shape, SEQUENCES, CONTEXT, nullptr);
        space.given = own(sizes.of[WIDE] * sizeof(float));
        space.queries = own(sizes.of[WIDE] * sizeof(float));
        space.keys = own(sizes.of[WIDE] * sizeof(float));
        space.values = own(sizes.of[WIDE] * sizeof(float));
        space.reading = own(sizes.of[WIDE] * sizeof(float));
        space.between = own(sizes.of[WIDE] * sizeof(float));
        space.given_again = own(sizes.of[WIDE] * sizeof(float));
        space.added = own(sizes.of[WIDE] * sizeof(float));
        space.hidden = own(sizes.of[HIDDEN] * sizeof(float));
        space.squares = own(sizes.of[HIDDEN] * sizeof(float));
        space.head_queries = own(sizes.of[HEAD] * sizeof(float));
        space.head_keys = own(sizes.of[HEAD] * sizeof(float));
        space.head_values = own(sizes.of[HEAD] * sizeof(float));
        space.head_reading = own(sizes.of[HEAD] * sizeof(float));
        space.scores = own(sizes.of[SQUARE] * sizeof(float));
        space.row = own(WIDTH * sizeof(float));
        space.spare = own(sizes.spare * sizeof(float));
        own_terms(space.given_terms, count);
        own_terms(space.queries_terms, count);
        own_terms(space.keys_terms, count);
        own_terms(space.shares_terms, count);
        own_terms(space.values_terms, count);
        own_terms(space.across_terms, count);
        own_terms(space.reading_terms, count);
        own_terms(space.given_again_terms, count);
        own_terms(space.squares_terms, count);
        own_terms(space.given_last_terms, count);

        float *const in = own(sizes.of[WIDE] * sizeof(float));
        float *const out = own(sizes.of[WIDE] * sizeof(float));

        memcpy(in, vectors, sizes.of[WIDE] * sizeof(float));
        model_block_forward(out, in, &shape, &block, &space, SEQUENCES, CONTEXT);
        CHECK(memcmp(out, vectors + sizes.of[WIDE], sizes.of[WIDE] * sizeof(float)) == 0);
        CHECK(memcmp(in, vectors, sizes.of[WIDE] * sizeof(float)) == 0);
        CHECK(owned_kept());

        free(shares);
        free(vectors);
        free(memory);
        for (size_t term = 0; term < count; term++) {
            free_matrix(&block.query[term]);
            free_matrix(&block.key[term]);
            free_matrix(&block.value[term]);
            free_matrix(&block.read[term]);
            free_matrix(&block.first[term]);
            free_matrix(&block.second[term]);
            free_matrix(&model.embedding[term]);
            free_matrix(&model.output[term]);
        }
    }
}

// The vector of one token, as a matrix.
static void test_vector(void)
{
    static const size_t tokens[] = {0, 1, 63, 64, 127};
    float *const values = taken(FLOATS * sizeof(float));
    float *const all = taken(FLOATS * sizeof(float));
    float row[LENGTH + 1];
    struct nvfp4 matrix = fresh_matrix(ROWS, LENGTH);

    draw(values, FLOATS, 30, 16);
    nvfp4_quantize(&matrix, values);
    nvfp4_values(all, &matrix);
    for (size_t i = 0; i < COUNT(tokens); i++) {
        const struct nvfp4 one = model_vector(&matrix, tokens[i]);

        CHECK(one.rows == 1 && one.length == LENGTH && one.exponent == matrix.exponent);
        CHECK(nvfp4_valid(&one));
        memset(row, UNWRITTEN, sizeof row);
        nvfp4_values(row, &one);
        CHECK(memcmp(row, all + tokens[i] * LENGTH, LENGTH * sizeof(float)) == 0);
        CHECK(all_bytes((const uint8_t *)(const void *)(row + LENGTH), sizeof(float), UNWRITTEN));
    }
    free_matrix(&matrix);
    free(values);
    free(all);
}

// The numbers of a head, out of the vectors and back into them.
static void test_heads(void)
{
    enum : size_t { WIDTH = 192, CONTEXT = 128, SEQUENCES = 3, ALL = SEQUENCES * CONTEXT * WIDTH };
    float *const vectors = taken(ALL * sizeof(float));
    float *const back = taken(ALL * sizeof(float));
    float *const head = taken((CONTEXT * MODEL_HEAD + 1) * sizeof(float));
    bool right = true;

    // Every float says where it stands.
    for (size_t i = 0; i < ALL; i++) {
        vectors[i] = (float)i;
    }
    memset(back, UNWRITTEN, ALL * sizeof(float));
    for (size_t sequence = 0; sequence < SEQUENCES; sequence++) {
        for (size_t number = 0; number < WIDTH / MODEL_HEAD; number++) {
            memset(head, UNWRITTEN, (CONTEXT * MODEL_HEAD + 1) * sizeof(float));
            model_head_of(head, vectors, WIDTH, CONTEXT, sequence, number);
            for (size_t place = 0; place < CONTEXT; place++) {
                for (size_t i = 0; i < MODEL_HEAD; i++) {
                    const size_t from =
                        (sequence * CONTEXT + place) * WIDTH + number * MODEL_HEAD + i;

                    right &= head[place * MODEL_HEAD + i] == (float)from;
                }
            }
            right &= all_bytes((const uint8_t *)(const void *)(head + CONTEXT * MODEL_HEAD),
                               sizeof(float), UNWRITTEN);
            // Back into other vectors: after the heads of a sequence its
            // vectors are whole, and those of the next are untouched.
            model_head_into(back, head, WIDTH, CONTEXT, sequence, number);
        }
        right &= memcmp(back, vectors, (sequence + 1) * CONTEXT * WIDTH * sizeof(float)) == 0;
        right &= all_bytes((const uint8_t *)(const void *)(back + (sequence + 1) * CONTEXT * WIDTH),
                           (SEQUENCES - 1 - sequence) * CONTEXT * WIDTH * sizeof(float),
                           UNWRITTEN);
    }
    CHECK(right);
    // One head of one sequence alone, and nothing beside it.
    memset(back, UNWRITTEN, ALL * sizeof(float));
    model_head_of(head, vectors, WIDTH, CONTEXT, 1, 2);
    model_head_into(back, head, WIDTH, CONTEXT, 1, 2);
    right = true;
    for (size_t i = 0; i < ALL; i++) {
        const bool written = i / (CONTEXT * WIDTH) == 1 && i % WIDTH / MODEL_HEAD == 2;

        right &= written ? back[i] == (float)i
                         : all_bytes((const uint8_t *)(const void *)&back[i], sizeof(float),
                                     UNWRITTEN);
    }
    CHECK(right);
    free(vectors);
    free(back);
    free(head);
}

void test_model_parts(void)
{
    test_sizes();
    test_take();
    test_laid();
    test_quantize();
    test_multiply();
    test_block();
    test_vector();
    test_heads();
}
