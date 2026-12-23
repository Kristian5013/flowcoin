// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "engine/model.h"

#include "base/bytes.h"
#include "crypto/keccak.h"
#include "test/check.h"
#include "test/model/vectors.h"
#include "test/suites.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

// The numbers of the header.
static_assert(MODEL_HEAD == 64 && MODEL_TERMS_MAX == 2 && MODEL_KINDS == 17);
static_assert(MODEL_WIDTH_MAX == 65536 && MODEL_HIDDEN_MAX == 524288);
static_assert(MODEL_TOKENS_MAX == 524288 && MODEL_BLOCKS_MAX == 65536);
static_assert(MODEL_PLACES_MAX == 524288);

enum : size_t {
    // The most blocks of a model of the tests, and the most floats of one
    // of its matrices.
    BLOCKS_MAX = 4,
    FLOATS_MAX = 65536,
    // An array that a function writes is followed by this many bytes that
    // hold UNWRITTEN before the call.
    GUARD = 256,
    DIGEST_LEN = 32,
};

enum : uint8_t { UNWRITTEN = 0x5c };

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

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

// Memory of the tests, which is there or the tests end: so many bytes and
// GUARD more, all of them zero. After a matrix that is what the format has
// for vectors of zeros, so that a vector past the last one is read as one
// and refused by no other check than that of its number.
static void *taken(size_t bytes)
{
    void *const memory = calloc(bytes + GUARD, 1);

    if (memory == nullptr) {
        abort();
    }
    return memory;
}

// A number of two bytes, the lowest first.
static uint32_t two_bytes(const uint8_t *bytes)
{
    return (uint32_t)bytes[0] | (uint32_t)bytes[1] << 8;
}

// The floats of a term of a matrix, as vectors.h describes them.
static float drawn[FLOATS_MAX];

static void draw_floats(size_t count, uint8_t number, uint8_t kind, uint8_t block, uint8_t term,
                        int power)
{
    static const char label[] = "FlowCoin model test floats";
    static uint8_t stream[2 * FLOATS_MAX];
    uint8_t input[sizeof label + 3];
    // Two to the power less 15, which a whole number of 16 bits is
    // multiplied with exactly.
    const float unit = float_of((uint32_t)(127 + power - 15) << 23);

    assert(count <= FLOATS_MAX);
    memcpy(input, label, sizeof label - 1);
    input[sizeof label - 1] = number;
    input[sizeof label] = kind;
    input[sizeof label + 1] = block;
    input[sizeof label + 2] = term;
    shake256(stream, 2 * count, input, sizeof input);
    for (size_t i = 0; i < count; i++) {
        drawn[i] = (float)((int)two_bytes(stream + 2 * i) - 32768) * unit;
    }
}

// How large the floats of the first term of a matrix are, by its kind.
static int power_of(enum model_kind kind)
{
    return kind == MODEL_EMBEDDING ? 0 : kind == MODEL_READ || kind == MODEL_SECOND ? -3 : -2;
}

// The terms of a matrix of a model of a case, in memory of their own.
static void make_matrix(struct nvfp4 *terms, size_t count, size_t rows, size_t length,
                        uint8_t number, enum model_kind kind, size_t block)
{
    for (size_t term = 0; term < count; term++) {
        terms[term] = (struct nvfp4){
            .elements = taken(nvfp4_elements_bytes(rows, length)),
            .scales = taken(nvfp4_scales_bytes(rows, length)),
            .rows = rows,
            .length = length,
        };
        draw_floats(rows * length, number, (uint8_t)kind, (uint8_t)block, (uint8_t)term,
                    power_of(kind) - 4 * (int)term);
        if (kind == MODEL_EMBEDDING) {
            nvfp4_quantize(&terms[term], drawn);
        } else {
            nvfp4_quantize_transposable(&terms[term], drawn);
        }
    }
    for (size_t term = count; term < MODEL_TERMS_MAX; term++) {
        terms[term] = (struct nvfp4){.elements = nullptr};
    }
}

static void free_matrix(struct nvfp4 *terms)
{
    for (size_t term = 0; term < MODEL_TERMS_MAX; term++) {
        free(terms[term].elements);
        free(terms[term].scales);
        terms[term] = (struct nvfp4){.elements = nullptr};
    }
}

// A model of the tests and what a run of it takes and writes.
struct made {
    struct model model;
    struct model_block blocks[BLOCKS_MAX];
    size_t sequences;
    size_t context;
    uint32_t *tokens;
    float *shares;
    float *vectors;
    uint8_t *memory;
    size_t shares_count;
    size_t vectors_count;
    size_t memory_bytes;
};

static struct model_shape shape_of(const struct model_case *made)
{
    struct model_shape shape = {
        .tokens = made->tokens,
        .width = made->width,
        .hidden = made->hidden,
        .blocks = made->blocks,
    };

    for (size_t kind = 0; kind < MODEL_KINDS; kind++) {
        shape.terms[kind] = (made->two >> kind & 1) != 0 ? 2 : 1;
    }
    return shape;
}

static void make_model(struct made *made, const struct model_case *from)
{
    const struct model_shape shape = shape_of(from);
    const uint8_t *const terms = shape.terms;
    const size_t places = from->sequences * from->context;
    static const char label[] = "FlowCoin model test tokens";
    uint8_t input[sizeof label];
    uint8_t *stream;

    assert(shape.blocks <= BLOCKS_MAX);
    made->model = (struct model){.shape = shape, .blocks = made->blocks};
    make_matrix(made->model.embedding, terms[MODEL_EMBEDDING], shape.tokens, shape.width,
                from->number, MODEL_EMBEDDING, 0);
    make_matrix(made->model.output, terms[MODEL_OUTPUT], shape.tokens, shape.width, from->number,
                MODEL_OUTPUT, 0);
    for (size_t at = 0; at < BLOCKS_MAX; at++) {
        struct model_block *const block = &made->blocks[at];
        const bool there = at < shape.blocks;

        make_matrix(block->query, there ? terms[MODEL_QUERY] : 0, shape.width, shape.width,
                    from->number, MODEL_QUERY, at);
        make_matrix(block->key, there ? terms[MODEL_KEY] : 0, shape.width, shape.width,
                    from->number, MODEL_KEY, at);
        make_matrix(block->value, there ? terms[MODEL_VALUE] : 0, shape.width, shape.width,
                    from->number, MODEL_VALUE, at);
        make_matrix(block->read, there ? terms[MODEL_READ] : 0, shape.width, shape.width,
                    from->number, MODEL_READ, at);
        make_matrix(block->first, there ? terms[MODEL_FIRST] : 0, shape.hidden, shape.width,
                    from->number, MODEL_FIRST, at);
        make_matrix(block->second, there ? terms[MODEL_SECOND] : 0, shape.width, shape.hidden,
                    from->number, MODEL_SECOND, at);
    }

    made->sequences = from->sequences;
    made->context = from->context;
    made->tokens = taken(places * sizeof(uint32_t));
    stream = taken(2 * places);
    memcpy(input, label, sizeof label - 1);
    input[sizeof label - 1] = from->number;
    shake256(stream, 2 * places, input, sizeof input);
    for (size_t place = 0; place < places; place++) {
        made->tokens[place] = two_bytes(stream + 2 * place) % (uint32_t)shape.tokens;
    }
    free(stream);

    made->shares_count = places * shape.tokens;
    made->vectors_count = (shape.blocks + 1) * places * shape.width;
    made->memory_bytes = model_forward_bytes(&shape, from->sequences, from->context);
    made->shares = taken(made->shares_count * sizeof(float));
    made->vectors = taken(made->vectors_count * sizeof(float));
    made->memory = taken(made->memory_bytes);
}

static void free_model(struct made *made)
{
    free_matrix(made->model.embedding);
    free_matrix(made->model.output);
    for (size_t at = 0; at < BLOCKS_MAX; at++) {
        free_matrix(made->blocks[at].query);
        free_matrix(made->blocks[at].key);
        free_matrix(made->blocks[at].value);
        free_matrix(made->blocks[at].read);
        free_matrix(made->blocks[at].first);
        free_matrix(made->blocks[at].second);
    }
    free(made->tokens);
    free(made->shares);
    free(made->vectors);
    free(made->memory);
}

// Runs a model with every byte that it is to write, and those that follow,
// set to `fill` before, and checks that those that follow are kept.
static void run(struct made *made, uint8_t fill)
{
    const size_t shares_bytes = made->shares_count * sizeof(float);
    const size_t vectors_bytes = made->vectors_count * sizeof(float);

    memset(made->shares, fill, shares_bytes + GUARD);
    memset(made->vectors, fill, vectors_bytes + GUARD);
    memset(made->memory, fill, made->memory_bytes + GUARD);
    model_forward(made->shares, made->vectors, &made->model, made->tokens, made->sequences,
                  made->context, made->memory);
    CHECK(all_bytes((const uint8_t *)(const void *)made->shares + shares_bytes, GUARD, fill));
    CHECK(all_bytes((const uint8_t *)(const void *)made->vectors + vectors_bytes, GUARD, fill));
    CHECK(all_bytes(made->memory + made->memory_bytes, GUARD, fill));
}

// The digest that vectors.h gives of floats: four bytes each, the lowest
// first.
static void check_floats_digest(const float *values, size_t count, const char *hex)
{
    struct keccak sponge;
    uint8_t digest[DIGEST_LEN];
    uint8_t expected[DIGEST_LEN];

    shake256_init(&sponge);
    for (size_t i = 0; i < count; i++) {
        uint8_t bytes[4];

        store32_le(bytes, bits_of(values[i]));
        keccak_absorb(&sponge, bytes, sizeof bytes);
    }
    keccak_squeeze(&sponge, digest, sizeof digest);
    CHECK(unhex(expected, sizeof expected, hex) == sizeof expected);
    CHECK_BYTES(digest, expected, sizeof digest);
}

// The answers of the model of vectors.py.
static void test_cases(void)
{
    for (size_t i = 0; i < COUNT(model_cases); i++) {
        struct made made;

        make_model(&made, &model_cases[i]);
        CHECK(model_valid(&made.model));
        run(&made, UNWRITTEN);
        check_floats_digest(made.vectors, made.vectors_count, model_cases[i].vectors);
        check_floats_digest(made.shares, made.shares_count, model_cases[i].shares);
        free_model(&made);
    }
}

static bool same(const float *a, const float *b, size_t count)
{
    return memcmp(a, b, count * sizeof(float)) == 0;
}

// A copy of floats, in memory of its own.
static float *copy_of(const float *values, size_t count)
{
    float *const copy = taken(count * sizeof(float));

    memcpy(copy, values, count * sizeof(float));
    return copy;
}

// What follows from the words of model.h.
static void test_kinds(void)
{
    struct made made;
    bool right = true;

    // The case of two sequences, two heads and two blocks.
    make_model(&made, &model_cases[1]);

    const size_t context = made.context;
    const size_t tokens = made.model.shape.tokens;
    const size_t width = made.model.shape.width;
    const size_t blocks = made.model.shape.blocks;
    const size_t places = made.sequences * context;

    assert(made.sequences == 2 && blocks == 2 && width == 2 * MODEL_HEAD);
    run(&made, UNWRITTEN);

    float *const shares = copy_of(made.shares, made.shares_count);
    float *const vectors = copy_of(made.vectors, made.vectors_count);

    // Nothing is read from the memory that a run works in, nor from what
    // it writes: whatever is there before, the floats are the same. And a
    // run changes nothing that the next one takes.
    run(&made, 0xa3);
    CHECK(same(made.shares, shares, made.shares_count));
    CHECK(same(made.vectors, vectors, made.vectors_count));
    run(&made, 0);
    CHECK(same(made.shares, shares, made.shares_count));
    CHECK(same(made.vectors, vectors, made.vectors_count));

    // The shares of a place are none below zero and come to one, as
    // float32.h says of them.
    for (size_t place = 0; place < places; place++) {
        double sum = 0;

        for (size_t token = 0; token < tokens; token++) {
            const double share = (double)shares[place * tokens + token];

            right &= share >= 0;
            sum += share;
        }
        right &= sum >= 1 - 0x1p-23 && sum <= 1 + 0x1p-23;
    }
    CHECK(right);
    // The vectors that go into the first block are those that the
    // embedding has for the tokens.
    float *const embedded = taken(tokens * width * sizeof(float));

    assert(made.model.shape.terms[MODEL_EMBEDDING] == 1);
    nvfp4_values(embedded, &made.model.embedding[0]);
    right = true;
    for (size_t place = 0; place < places; place++) {
        right &= same(vectors + place * width, embedded + made.tokens[place] * width, width);
    }
    CHECK(right);
    free(embedded);

    // The two sequences in the other order: so what is written for them.
    for (size_t place = 0; place < context; place++) {
        const uint32_t token = made.tokens[place];

        made.tokens[place] = made.tokens[context + place];
        made.tokens[context + place] = token;
    }
    run(&made, UNWRITTEN);
    for (size_t block = 0; block <= blocks; block++) {
        const float *const now = made.vectors + block * places * width;
        const float *const then = vectors + block * places * width;

        CHECK(same(now, then + context * width, context * width));
        CHECK(same(now + context * width, then, context * width));
    }
    CHECK(same(made.shares, shares + context * tokens, context * tokens));
    CHECK(same(made.shares + context * tokens, shares, context * tokens));
    memcpy(made.tokens, made.tokens + context, context * sizeof(uint32_t));

    // Two sequences of the same tokens are computed alike, and as one of
    // them is by itself: the first sequence here, twice.
    run(&made, UNWRITTEN);
    for (size_t block = 0; block <= blocks; block++) {
        const float *const both = made.vectors + block * places * width;

        CHECK(same(both, both + context * width, context * width));
        CHECK(same(both, vectors + block * places * width, context * width));
    }
    CHECK(same(made.shares, made.shares + context * tokens, context * tokens));
    CHECK(same(made.shares, shares, context * tokens));
    made.sequences = 1;
    made.shares_count = context * tokens;
    made.vectors_count = (blocks + 1) * context * width;
    made.memory_bytes = model_forward_bytes(&made.model.shape, 1, context);
    run(&made, UNWRITTEN);
    for (size_t block = 0; block <= blocks; block++) {
        CHECK(same(made.vectors + block * context * width, vectors + block * places * width,
                   context * width));
    }
    CHECK(same(made.shares, shares, context * tokens));

    // With matrices of zeros where the two halves of a block end, the
    // blocks add nothing: the vectors come out of each as they went in.
    memset(drawn, 0, sizeof drawn);
    for (size_t block = 0; block < blocks; block++) {
        for (size_t term = 0; term < made.model.shape.terms[MODEL_READ]; term++) {
            nvfp4_quantize_transposable(&made.blocks[block].read[term], drawn);
        }
        for (size_t term = 0; term < made.model.shape.terms[MODEL_SECOND]; term++) {
            nvfp4_quantize_transposable(&made.blocks[block].second[term], drawn);
        }
    }
    CHECK(model_valid(&made.model));
    run(&made, UNWRITTEN);
    for (size_t block = 0; block <= blocks; block++) {
        CHECK(same(made.vectors + block * context * width, vectors, context * width));
    }
    free(shares);
    free(vectors);
    free_model(&made);
}

// The shapes that are within the limits.
static void test_shapes(void)
{
    static const size_t sizes[] = {0, 1, 63, 65, 96, 127, 64 + 32};
    const struct model_shape good = shape_of(&model_cases[1]);
    struct model_shape shape = good;

    CHECK(model_shape_valid(&good));
    // The smallest, and the largest.
    shape.tokens = shape.width = shape.hidden = MODEL_HEAD;
    shape.blocks = 1;
    CHECK(model_shape_valid(&shape));
    shape.tokens = MODEL_TOKENS_MAX;
    shape.width = MODEL_WIDTH_MAX;
    shape.hidden = MODEL_HIDDEN_MAX;
    shape.blocks = MODEL_BLOCKS_MAX;
    CHECK(model_shape_valid(&shape));
    // One size beyond its limit, each in turn, and no block.
    shape.tokens += MODEL_HEAD;
    CHECK(!model_shape_valid(&shape));
    shape.tokens -= MODEL_HEAD;
    shape.width += MODEL_HEAD;
    CHECK(!model_shape_valid(&shape));
    shape.width -= MODEL_HEAD;
    shape.hidden += MODEL_HEAD;
    CHECK(!model_shape_valid(&shape));
    shape.hidden -= MODEL_HEAD;
    shape.blocks += 1;
    CHECK(!model_shape_valid(&shape));
    shape.blocks = 0;
    CHECK(!model_shape_valid(&shape));
    shape.blocks = 1;
    CHECK(model_shape_valid(&shape));
    // Sizes that are not whole heads, and none.
    for (size_t i = 0; i < COUNT(sizes); i++) {
        shape = good;
        shape.tokens = sizes[i];
        CHECK(!model_shape_valid(&shape));
        shape = good;
        shape.width = sizes[i];
        CHECK(!model_shape_valid(&shape));
        shape = good;
        shape.hidden = sizes[i];
        CHECK(!model_shape_valid(&shape));
    }
    // No term and three terms, of each kind in turn.
    for (size_t kind = 0; kind < MODEL_KINDS; kind++) {
        shape = good;
        shape.terms[kind] = 0;
        CHECK(!model_shape_valid(&shape));
        shape.terms[kind] = 2;
        CHECK(model_shape_valid(&shape));
        shape.terms[kind] = 3;
        CHECK(!model_shape_valid(&shape));
    }
}

// The matrices of a model by their kinds, for the tests that go through
// them all: of the first block and of the last.
struct named {
    struct nvfp4 *terms;
    enum model_kind kind;
};

static size_t name_matrices(struct named *names, struct made *made)
{
    const size_t last = made->model.shape.blocks - 1;
    size_t count = 0;

    names[count++] = (struct named){made->model.embedding, MODEL_EMBEDDING};
    names[count++] = (struct named){made->model.output, MODEL_OUTPUT};
    for (size_t at = 0; at <= last; at += last == 0 ? 1 : last) {
        struct model_block *const block = &made->blocks[at];

        names[count++] = (struct named){block->query, MODEL_QUERY};
        names[count++] = (struct named){block->key, MODEL_KEY};
        names[count++] = (struct named){block->value, MODEL_VALUE};
        names[count++] = (struct named){block->read, MODEL_READ};
        names[count++] = (struct named){block->first, MODEL_FIRST};
        names[count++] = (struct named){block->second, MODEL_SECOND};
    }
    return count;
}

// The models that the way forward takes.
static void test_valid(void)
{
    // Two blocks with one term for each kind, and with two.
    for (size_t which = 0; which < 2; which++) {
        struct model_case from = model_cases[1];
        struct named names[2 + 2 * 6];
        struct made made;

        from.two = which == 0 ? 0 : (UINT32_C(1) << MODEL_KINDS) - 1;
        make_model(&made, &from);

        const size_t count = name_matrices(names, &made);
        const size_t terms = which + 1;

        assert(count == COUNT(names));
        CHECK(model_valid(&made.model));
        for (size_t i = 0; i < count; i++) {
            for (size_t term = 0; term < MODEL_TERMS_MAX; term++) {
                struct nvfp4 *const matrix = &names[i].terms[term];
                const struct nvfp4 kept = *matrix;
                const bool counts = term < terms;
                uint8_t *const scale = counts ? &matrix->scales[matrix->rows / 2 *
                                                                (matrix->length / NVFP4_BLOCK)]
                                              : nullptr;

                // Other sizes than the shape gives: of a term that the
                // kind has, not of one that it has not.
                matrix->rows += MODEL_HEAD;
                CHECK(model_valid(&made.model) == !counts);
                matrix->rows = kept.rows;
                matrix->length += MODEL_HEAD;
                CHECK(model_valid(&made.model) == !counts);
                matrix->length = kept.length;
                if (!counts) {
                    continue;
                }
                // A matrix of the two sizes the other way round.
                if (kept.rows != kept.length) {
                    matrix->rows = kept.length;
                    matrix->length = kept.rows;
                    CHECK(!model_valid(&made.model));
                    *matrix = kept;
                }
                // An exponent beyond the limits, and a scale that the
                // format does not have.
                matrix->exponent = NVFP4_EXPONENT_MAX + 1;
                CHECK(!model_valid(&made.model));
                matrix->exponent = kept.exponent;
                const uint8_t scale_kept = *scale;

                *scale = NVFP4_SCALE_MAX + 1;
                CHECK(!model_valid(&made.model));
                // A scale that the vectors beside its own do not have,
                // with the same exponent: a valid matrix, whose transpose
                // is none. The embedding may be one, and no other matrix.
                *scale = scale_kept ^ 1;
                CHECK(nvfp4_valid(matrix) && !nvfp4_transposable(matrix));
                CHECK(model_valid(&made.model) == (names[i].kind == MODEL_EMBEDDING));
                *scale = scale_kept;
                CHECK(model_valid(&made.model));
            }
        }
        // A shape that is not valid.
        made.model.shape.blocks = 0;
        CHECK(!model_valid(&made.model));
        made.model.shape.blocks = from.blocks;
        made.model.shape.width += 1;
        CHECK(!model_valid(&made.model));
        made.model.shape.width -= 1;
        CHECK(model_valid(&made.model));
        free_model(&made);
    }
}

// What a call is made with, for the tests that make it on a stack of its
// own or in a process of its own.
struct call {
    struct made *made;
    struct model_shape shape;
    size_t sequences;
    size_t context;
};

static void run_forward(void *argument)
{
    const struct call *const call = argument;
    struct made *const made = call->made;

    model_forward(made->shares, made->vectors, &made->model, made->tokens, call->sequences,
                  call->context, made->memory);
}

static void run_bytes(void *argument)
{
    const struct call *const call = argument;
    volatile size_t bytes = model_forward_bytes(&call->shape, call->sequences, call->context);

    (void)bytes;
}

// What the functions refuse ends in abort().
static void test_refused(void)
{
    struct made made;
    struct call call;

    make_model(&made, &model_cases[0]);
    call = (struct call){&made, made.model.shape, made.sequences, made.context};
    CHECK(!check_aborts(run_forward, &call));
    CHECK(!check_aborts(run_bytes, &call));

    // No sequence, no place, a context that is not whole heads.
    call.sequences = 0;
    CHECK(check_aborts(run_forward, &call) && check_aborts(run_bytes, &call));
    call.sequences = 1;
    call.context = 0;
    CHECK(check_aborts(run_forward, &call) && check_aborts(run_bytes, &call));
    call.context = MODEL_HEAD + 1;
    CHECK(check_aborts(run_forward, &call) && check_aborts(run_bytes, &call));
    call.context = MODEL_HEAD / 2;
    CHECK(check_aborts(run_forward, &call) && check_aborts(run_bytes, &call));
    // More places than are computed at a time: in one sequence, and in
    // many. As many as that are counted.
    call.context = MODEL_PLACES_MAX + MODEL_HEAD;
    CHECK(check_aborts(run_forward, &call) && check_aborts(run_bytes, &call));
    call.context = MODEL_PLACES_MAX;
    CHECK(!check_aborts(run_bytes, &call));
    call.sequences = 2;
    CHECK(check_aborts(run_forward, &call) && check_aborts(run_bytes, &call));
    call.context = MODEL_HEAD;
    call.sequences = MODEL_PLACES_MAX / MODEL_HEAD;
    CHECK(!check_aborts(run_bytes, &call));
    call.sequences += 1;
    CHECK(check_aborts(run_forward, &call) && check_aborts(run_bytes, &call));
    // So many sequences that their places are a number of fewer bits.
    call.sequences = SIZE_MAX / MODEL_HEAD + 2;
    CHECK(check_aborts(run_forward, &call) && check_aborts(run_bytes, &call));
    call.sequences = made.sequences;
    call.context = made.context;

    // A shape that is not valid, and a model that is not.
    call.shape.hidden = 0;
    CHECK(check_aborts(run_bytes, &call));
    made.model.shape.terms[MODEL_SHARES] = 3;
    CHECK(check_aborts(run_forward, &call));
    made.model.shape.terms[MODEL_SHARES] = 1;
    made.model.output[0].exponent -= 100;
    CHECK(check_aborts(run_forward, &call));
    made.model.output[0].exponent += 100;
    CHECK(!check_aborts(run_forward, &call));

    // A token that the model does not have: the first, and the last.
    made.tokens[0] = (uint32_t)made.model.shape.tokens;
    CHECK(check_aborts(run_forward, &call));
    made.tokens[0] = (uint32_t)made.model.shape.tokens - 1;
    CHECK(!check_aborts(run_forward, &call));
    made.tokens[made.context - 1] = UINT32_MAX;
    CHECK(check_aborts(run_forward, &call));
    free_model(&made);
}

// The arrays of a call where the process has no memory behind them, and
// then none before them: nothing is read or written outside them.
static void test_fenced(void)
{
    enum : size_t { SPANS = 4 };

    for (size_t which = 0; which < 2; which++) {
        // One term for each kind, and two.
        const struct model_case *const from = &model_cases[which == 0 ? 1 : 4];
        struct made made;

        make_model(&made, from);
        run(&made, UNWRITTEN);

        const size_t places = made.sequences * made.context;
        const size_t bytes[SPANS] = {
            made.shares_count * sizeof(float),
            made.vectors_count * sizeof(float),
            places * sizeof(uint32_t),
            made.memory_bytes,
        };

        for (size_t before = 0; before < 2; before++) {
            uint8_t *spans[SPANS];
            uint8_t *at[SPANS];
            size_t lens[SPANS];

            for (size_t i = 0; i < SPANS; i++) {
                spans[i] = check_fenced(bytes[i], &lens[i]);
                at[i] = before != 0 ? spans[i] : spans[i] + lens[i] - bytes[i];
            }
            float *const shares = (float *)(void *)at[0];
            float *const vectors = (float *)(void *)at[1];
            uint32_t *const tokens = (uint32_t *)(void *)at[2];

            memcpy(tokens, made.tokens, bytes[2]);
            model_forward(shares, vectors, &made.model, tokens, made.sequences, made.context,
                          at[3]);
            CHECK(same(shares, made.shares, made.shares_count));
            CHECK(same(vectors, made.vectors, made.vectors_count));
            for (size_t i = 0; i < SPANS; i++) {
                check_unfenced(spans[i], lens[i]);
            }
        }
        free_model(&made);
    }
}

#if defined(__OPTIMIZE__) && !defined(__SANITIZE_ADDRESS__)

// The functions use less of the stack than model.h says.
static void test_stack(void)
{
    enum : size_t { MOST = 32 * 1024 };

    for (size_t which = 0; which < 2; which++) {
        struct made made;
        struct call call;

        make_model(&made, &model_cases[which == 0 ? 1 : 4]);
        call = (struct call){&made, made.model.shape, made.sequences, made.context};
        CHECK(check_stack(run_forward, &call).len < MOST);
        CHECK(check_stack(run_bytes, &call).len < MOST);
        free_model(&made);
    }
}

#endif

void test_model(void)
{
    test_cases();
    test_kinds();
    test_shapes();
    test_valid();
    test_refused();
    test_fenced();
#if defined(__OPTIMIZE__) && !defined(__SANITIZE_ADDRESS__)
    test_stack();
#endif
}
