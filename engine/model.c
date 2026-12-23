// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "engine/model.h"

#include "engine/float32.h"

#include <assert.h>
#include <string.h>

// A head is what float32_turn() turns the pairs of, and one group of the
// format.
static_assert((size_t)MODEL_HEAD == (size_t)FLOAT32_HEAD);
static_assert((size_t)MODEL_HEAD == (size_t)NVFP4_GROUP);
// A vector goes through float32_norm(), and everything that is quantized
// is a matrix of the format both ways round.
static_assert((size_t)MODEL_WIDTH_MAX <= (size_t)FLOAT32_LENGTH_MAX);
static_assert((size_t)MODEL_HIDDEN_MAX <= (size_t)NVFP4_LENGTH_MAX);
static_assert((size_t)MODEL_TOKENS_MAX <= (size_t)NVFP4_LENGTH_MAX);
static_assert((size_t)MODEL_TOKENS_MAX <= (size_t)FLOAT32_ROW_MAX);
static_assert((size_t)MODEL_PLACES_MAX <= (size_t)NVFP4_LENGTH_MAX);

static bool model_size_valid(size_t size, size_t most)
{
    return size != 0 && size % MODEL_HEAD == 0 && size <= most;
}

bool model_shape_valid(const struct model_shape *shape)
{
    for (size_t kind = 0; kind < MODEL_KINDS; kind++) {
        if (shape->terms[kind] < 1 || shape->terms[kind] > MODEL_TERMS_MAX) {
            return false;
        }
    }
    return model_size_valid(shape->tokens, MODEL_TOKENS_MAX) &&
           model_size_valid(shape->width, MODEL_WIDTH_MAX) &&
           model_size_valid(shape->hidden, MODEL_HIDDEN_MAX) && shape->blocks >= 1 &&
           shape->blocks <= MODEL_BLOCKS_MAX;
}

// Whether the terms of a matrix of a model are matrices of the sizes that
// it has, and such as can be multiplied from both sides.
static bool model_matrix_valid(const struct nvfp4 *terms, size_t count, size_t rows,
                               size_t length)
{
    for (size_t term = 0; term < count; term++) {
        if (terms[term].rows != rows || terms[term].length != length ||
            !nvfp4_transposable(&terms[term])) {
            return false;
        }
    }
    return true;
}

bool model_valid(const struct model *model)
{
    const struct model_shape *const shape = &model->shape;

    if (!model_shape_valid(shape)) {
        return false;
    }
    // The vector of a token is looked up, and multiplied with nothing.
    for (size_t term = 0; term < shape->terms[MODEL_EMBEDDING]; term++) {
        if (model->embedding[term].rows != shape->tokens ||
            model->embedding[term].length != shape->width ||
            !nvfp4_valid(&model->embedding[term])) {
            return false;
        }
    }
    if (!model_matrix_valid(model->output, shape->terms[MODEL_OUTPUT], shape->tokens,
                            shape->width)) {
        return false;
    }
    for (size_t at = 0; at < shape->blocks; at++) {
        const struct model_block *const block = &model->blocks[at];
        const size_t width = shape->width;

        if (!model_matrix_valid(block->query, shape->terms[MODEL_QUERY], width, width) ||
            !model_matrix_valid(block->key, shape->terms[MODEL_KEY], width, width) ||
            !model_matrix_valid(block->value, shape->terms[MODEL_VALUE], width, width) ||
            !model_matrix_valid(block->read, shape->terms[MODEL_READ], width, width) ||
            !model_matrix_valid(block->first, shape->terms[MODEL_FIRST], shape->hidden, width) ||
            !model_matrix_valid(block->second, shape->terms[MODEL_SECOND], width,
                                shape->hidden)) {
            return false;
        }
    }
    return true;
}

// What a run works in: arrays of floats, and the matrices that floats are
// quantized into, each as the terms of its kind. All of it lies in the
// memory of the caller, one array after another.
struct model_space {
    // For n places: the vectors as either half is given them, the
    // queries, keys and values, what the heads read, and the vectors
    // between the two halves; n vectors of `width` each.
    float *given;
    float *queries;
    float *keys;
    float *values;
    float *reading;
    float *between;
    float *given_again;
    // What is added to the vectors: n vectors of `width`.
    float *added;
    // Between the two matrices of the second half: n vectors of `hidden`
    // before the square and after it.
    float *hidden;
    float *squares;
    // Of one head of one sequence: its queries, keys and values and what
    // it reads, `context` vectors of 64 each, and its scores, which
    // become its shares: `context` vectors of `context`.
    float *head_queries;
    float *head_keys;
    float *head_values;
    float *head_reading;
    float *scores;
    // A vector of `width`, for the second term of the vector of a token.
    float *row;
    // As many floats as the largest place with a second term has, and as
    // the largest product that has more terms than one.
    float *spare;
    struct nvfp4 given_terms[MODEL_TERMS_MAX];
    struct nvfp4 queries_terms[MODEL_TERMS_MAX];
    struct nvfp4 keys_terms[MODEL_TERMS_MAX];
    struct nvfp4 shares_terms[MODEL_TERMS_MAX];
    struct nvfp4 values_terms[MODEL_TERMS_MAX];
    // The values the other way round: 64 vectors of `context`.
    struct nvfp4 across_terms[MODEL_TERMS_MAX];
    struct nvfp4 reading_terms[MODEL_TERMS_MAX];
    struct nvfp4 given_again_terms[MODEL_TERMS_MAX];
    struct nvfp4 squares_terms[MODEL_TERMS_MAX];
    struct nvfp4 given_last_terms[MODEL_TERMS_MAX];
};

// Memory that is given out piece by piece, each piece at a multiple of 64
// bytes. Without memory the pieces are counted and nothing is given out.
struct model_memory {
    uint8_t *bytes;
    size_t taken;
};

static void *model_take(struct model_memory *memory, size_t bytes)
{
    void *const piece = memory->bytes == nullptr ? nullptr : memory->bytes + memory->taken;

    memory->taken += (bytes + 63) / 64 * 64;
    return piece;
}

static float *model_take_floats(struct model_memory *memory, size_t count)
{
    return model_take(memory, count * sizeof(float));
}

// The matrices of the terms of a place, of `rows` vectors of `length`.
static void model_take_terms(struct model_memory *memory, struct nvfp4 *terms, size_t count,
                             size_t rows, size_t length)
{
    for (size_t term = 0; term < count; term++) {
        terms[term].rows = rows;
        terms[term].length = length;
        terms[term].elements = model_take(memory, nvfp4_elements_bytes(rows, length));
        terms[term].scales = model_take(memory, nvfp4_scales_bytes(rows, length));
    }
}

static size_t model_larger(size_t a, size_t b)
{
    return a > b ? a : b;
}

// Lays the arrays of a run out in memory, and returns the bytes that they
// take. With no memory it only counts them.
static size_t model_lay(struct model_space *space, const struct model_shape *shape,
                        size_t sequences, size_t context, uint8_t *bytes)
{
    struct model_memory memory = {bytes, 0};
    const uint8_t *const terms = shape->terms;
    const size_t places = sequences * context;
    const size_t wide = places * shape->width;
    const size_t hidden = places * shape->hidden;
    const size_t head = context * MODEL_HEAD;
    const size_t square = context * context;
    size_t spare = 0;

    space->given = model_take_floats(&memory, wide);
    space->queries = model_take_floats(&memory, wide);
    space->keys = model_take_floats(&memory, wide);
    space->values = model_take_floats(&memory, wide);
    space->reading = model_take_floats(&memory, wide);
    space->between = model_take_floats(&memory, wide);
    space->given_again = model_take_floats(&memory, wide);
    space->added = model_take_floats(&memory, wide);
    space->hidden = model_take_floats(&memory, hidden);
    space->squares = model_take_floats(&memory, hidden);
    space->head_queries = model_take_floats(&memory, head);
    space->head_keys = model_take_floats(&memory, head);
    space->head_values = model_take_floats(&memory, head);
    space->head_reading = model_take_floats(&memory, head);
    space->scores = model_take_floats(&memory, square);
    space->row = model_take_floats(&memory, shape->width);

    // A second term is a matrix of what the first left, which is as many
    // floats as the place has. And a product of two places with more
    // terms than one in all is added up through a second array of its
    // size. Either takes the spare floats, so a kind with two terms asks
    // for those of its place, if it is not a matrix of the model, and for
    // those of the products that it is in. What a head has in 64 numbers
    // for a place is no more than what it has for every pair of places.
    if (terms[MODEL_GIVEN] > 1 || terms[MODEL_QUERY] > 1 || terms[MODEL_KEY] > 1 ||
        terms[MODEL_VALUE] > 1 || terms[MODEL_READING] > 1 || terms[MODEL_READ] > 1 ||
        terms[MODEL_GIVEN_AGAIN] > 1 || terms[MODEL_SQUARES] > 1 || terms[MODEL_SECOND] > 1 ||
        terms[MODEL_GIVEN_LAST] > 1) {
        spare = model_larger(spare, wide);
    }
    if (terms[MODEL_GIVEN_AGAIN] > 1 || terms[MODEL_FIRST] > 1 || terms[MODEL_SQUARES] > 1) {
        spare = model_larger(spare, hidden);
    }
    if (terms[MODEL_QUERIES] > 1 || terms[MODEL_KEYS] > 1 || terms[MODEL_SHARES] > 1) {
        spare = model_larger(spare, square);
    }
    if (terms[MODEL_VALUES] > 1) {
        spare = model_larger(spare, head);
    }
    if (terms[MODEL_GIVEN_LAST] > 1 || terms[MODEL_OUTPUT] > 1) {
        spare = model_larger(spare, places * shape->tokens);
    }
    space->spare = model_take_floats(&memory, spare);

    model_take_terms(&memory, space->given_terms, terms[MODEL_GIVEN], places, shape->width);
    model_take_terms(&memory, space->queries_terms, terms[MODEL_QUERIES], context, MODEL_HEAD);
    model_take_terms(&memory, space->keys_terms, terms[MODEL_KEYS], context, MODEL_HEAD);
    model_take_terms(&memory, space->shares_terms, terms[MODEL_SHARES], context, context);
    model_take_terms(&memory, space->values_terms, terms[MODEL_VALUES], context, MODEL_HEAD);
    model_take_terms(&memory, space->across_terms, terms[MODEL_VALUES], MODEL_HEAD, context);
    model_take_terms(&memory, space->reading_terms, terms[MODEL_READING], places, shape->width);
    model_take_terms(&memory, space->given_again_terms, terms[MODEL_GIVEN_AGAIN], places,
                     shape->width);
    model_take_terms(&memory, space->squares_terms, terms[MODEL_SQUARES], places,
                     shape->hidden);
    model_take_terms(&memory, space->given_last_terms, terms[MODEL_GIVEN_LAST], places,
                     shape->width);
    return memory.taken;
}

// Whether a number of sequences and a context are such as are computed at
// a time.
static bool model_run_valid(size_t sequences, size_t context)
{
    return sequences >= 1 && model_size_valid(context, MODEL_PLACES_MAX) &&
           sequences <= MODEL_PLACES_MAX / context;
}

size_t model_forward_bytes(const struct model_shape *shape, size_t sequences, size_t context)
{
    struct model_space space;

    assert(model_shape_valid(shape) && model_run_valid(sequences, context));
    return model_lay(&space, shape, sequences, context, nullptr);
}

// Writes the terms of a place for its floats: the matrix nearest to them
// whose transpose is a matrix as well, and as a second term such a matrix
// of what the first leaves of the floats.
static void model_quantize(struct nvfp4 *terms, size_t count, const float *values, float *rest)
{
    const struct nvfp4 *const first = terms;

    nvfp4_quantize_transposable(terms, values);
    if (count > 1) {
        const size_t floats = first->rows * first->length;

        // The values of the first term with the other sign, which is one
        // bit of a float.
        nvfp4_values(rest, first);
        for (size_t i = 0; i < floats; i++) {
            uint32_t bits;

            memcpy(&bits, &rest[i], sizeof bits);
            bits ^= UINT32_C(1) << 31;
            memcpy(&rest[i], &bits, sizeof bits);
        }
        float32_add(rest, values, rest, floats);
        nvfp4_quantize_transposable(&terms[1], rest);
    }
}

// Writes the product of two places: each vector of the first with each
// vector of the second. With more terms it is the product of each term of
// the first with each term of the second, every term of the second with
// one of the first before any with the next, added up one after another.
static void model_multiply(float *product, float *other, const struct nvfp4 *a, size_t a_count,
                           const struct nvfp4 *b, size_t b_count)
{
    nvfp4_product(product, &a[0], &b[0]);
    for (size_t pair = 1; pair < a_count * b_count; pair++) {
        nvfp4_product(other, &a[pair / b_count], &b[pair % b_count]);
        float32_add(product, product, other, a[0].rows * b[0].rows);
    }
}

// The vector that a matrix has for one token, as a matrix of one vector.
static struct nvfp4 model_vector(const struct nvfp4 *matrix, size_t token)
{
    return (struct nvfp4){
        .elements = matrix->elements + nvfp4_elements_bytes(token, matrix->length),
        .scales = matrix->scales + nvfp4_scales_bytes(token, matrix->length),
        .rows = 1,
        .length = matrix->length,
        .exponent = matrix->exponent,
    };
}

// Copies the numbers of one head of one sequence out of n vectors of
// `width`, as `context` vectors of 64, or back into them.
static void model_head_of(float *head, const float *vectors, size_t width, size_t context,
                          size_t sequence, size_t number)
{
    for (size_t place = 0; place < context; place++) {
        memcpy(head + place * MODEL_HEAD,
               vectors + (sequence * context + place) * width + number * MODEL_HEAD,
               MODEL_HEAD * sizeof(float));
    }
}

static void model_head_into(float *vectors, const float *head, size_t width, size_t context,
                            size_t sequence, size_t number)
{
    for (size_t place = 0; place < context; place++) {
        memcpy(vectors + (sequence * context + place) * width + number * MODEL_HEAD,
               head + place * MODEL_HEAD, MODEL_HEAD * sizeof(float));
    }
}

// One block: writes the vectors that come out of it for those that go in.
static void model_block_forward(float *out, const float *in, const struct model_shape *shape,
                                const struct model_block *block, struct model_space *space,
                                size_t sequences, size_t context)
{
    const uint8_t *const terms = shape->terms;
    const size_t places = sequences * context;
    const size_t width = shape->width;

    // The first half. Every place asks, answers and gives.
    float32_norm(space->given, nullptr, in, places, width);
    model_quantize(space->given_terms, terms[MODEL_GIVEN], space->given, space->spare);
    model_multiply(space->queries, space->spare, space->given_terms, terms[MODEL_GIVEN],
                   block->query, terms[MODEL_QUERY]);
    model_multiply(space->keys, space->spare, space->given_terms, terms[MODEL_GIVEN],
                   block->key, terms[MODEL_KEY]);
    model_multiply(space->values, space->spare, space->given_terms, terms[MODEL_GIVEN],
                   block->value, terms[MODEL_VALUE]);
    float32_turn(space->queries, space->queries, places, width, 0, context, false);
    float32_turn(space->keys, space->keys, places, width, 0, context, false);
    for (size_t sequence = 0; sequence < sequences; sequence++) {
        for (size_t head = 0; head < width / MODEL_HEAD; head++) {
            model_head_of(space->head_queries, space->queries, width, context, sequence, head);
            model_head_of(space->head_keys, space->keys, width, context, sequence, head);
            model_head_of(space->head_values, space->values, width, context, sequence, head);
            model_quantize(space->queries_terms, terms[MODEL_QUERIES], space->head_queries,
                           space->spare);
            model_quantize(space->keys_terms, terms[MODEL_KEYS], space->head_keys, space->spare);
            // How much of each place a place reads: the scores of a head
            // of 64 numbers are taken over the root of 64.
            model_multiply(space->scores, space->spare, space->queries_terms,
                           terms[MODEL_QUERIES], space->keys_terms, terms[MODEL_KEYS]);
            float32_softmax(space->scores, space->scores, context, context, -3, true);
            model_quantize(space->shares_terms, terms[MODEL_SHARES], space->scores, space->spare);
            // What it reads there: the values, as the vectors along the
            // places that the shares are multiplied with.
            model_quantize(space->values_terms, terms[MODEL_VALUES], space->head_values,
                           space->spare);
            for (size_t term = 0; term < terms[MODEL_VALUES]; term++) {
                nvfp4_transpose(&space->across_terms[term], &space->values_terms[term]);
            }
            model_multiply(space->head_reading, space->spare, space->shares_terms,
                           terms[MODEL_SHARES], space->across_terms, terms[MODEL_VALUES]);
            model_head_into(space->reading, space->head_reading, width, context, sequence, head);
        }
    }
    model_quantize(space->reading_terms, terms[MODEL_READING], space->reading, space->spare);
    model_multiply(space->added, space->spare, space->reading_terms, terms[MODEL_READING],
                   block->read, terms[MODEL_READ]);
    float32_add(space->between, in, space->added, places * width);

    // The second half.
    float32_norm(space->given_again, nullptr, space->between, places, width);
    model_quantize(space->given_again_terms, terms[MODEL_GIVEN_AGAIN], space->given_again,
                   space->spare);
    model_multiply(space->hidden, space->spare, space->given_again_terms,
                   terms[MODEL_GIVEN_AGAIN], block->first, terms[MODEL_FIRST]);
    float32_square(space->squares, space->hidden, places * shape->hidden);
    model_quantize(space->squares_terms, terms[MODEL_SQUARES], space->squares, space->spare);
    model_multiply(space->added, space->spare, space->squares_terms, terms[MODEL_SQUARES],
                   block->second, terms[MODEL_SECOND]);
    float32_add(out, space->between, space->added, places * width);
}

void model_forward(float *shares, float *vectors, const struct model *model,
                   const uint32_t *tokens, size_t sequences, size_t context, void *memory)
{
    const struct model_shape *const shape = &model->shape;
    const uint8_t *const terms = shape->terms;
    struct model_space space;

    assert(model_valid(model) && model_run_valid(sequences, context));
    model_lay(&space, shape, sequences, context, memory);

    const size_t places = sequences * context;
    const size_t width = shape->width;

    for (size_t place = 0; place < places; place++) {
        float *const vector = vectors + place * width;

        assert(tokens[place] < shape->tokens);
        for (size_t term = 0; term < terms[MODEL_EMBEDDING]; term++) {
            const struct nvfp4 one = model_vector(&model->embedding[term], tokens[place]);

            nvfp4_values(term == 0 ? vector : space.row, &one);
            if (term != 0) {
                float32_add(vector, vector, space.row, width);
            }
        }
    }
    for (size_t block = 0; block < shape->blocks; block++) {
        model_block_forward(vectors + (block + 1) * places * width,
                            vectors + block * places * width, shape, &model->blocks[block],
                            &space, sequences, context);
    }
    float32_norm(space.given, nullptr, vectors + shape->blocks * places * width, places, width);
    model_quantize(space.given_last_terms, terms[MODEL_GIVEN_LAST], space.given, space.spare);
    model_multiply(shares, space.spare, space.given_last_terms, terms[MODEL_GIVEN_LAST],
                   model->output, terms[MODEL_OUTPUT]);
    float32_softmax(shares, shares, places, shape->tokens, 0, false);
}
