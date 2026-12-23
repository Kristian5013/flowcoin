// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "engine/model.h"
#include "test/bench.h"

#include <stdint.h>
#include <stdlib.h>

enum : size_t {
    // A small model, and the sequences that it is given at a time.
    TOKENS = 256,
    WIDTH = 256,
    HIDDEN = 1024,
    BLOCKS = 2,
    SEQUENCES = 4,
    CONTEXT = 256,
    PLACES = SEQUENCES * CONTEXT,
    // The most floats of one of its matrices.
    FLOATS = WIDTH * HIDDEN,
};

static struct model model;
static struct model_block blocks[BLOCKS];
static struct model_block_floats gradient_blocks[BLOCKS];
static struct model_floats gradients = {.blocks = gradient_blocks};
static uint32_t tokens[PLACES];
static uint32_t targets[PLACES];
static const uint8_t key[NVFP4_KEY_BYTES] = {1};
static float floats[FLOATS];
static float *shares;
static float *vectors;
static void *memory;
static uint64_t state = 1;

static void *taken(size_t bytes)
{
    void *const got = malloc(bytes);

    if (got == nullptr) {
        abort();
    }
    return got;
}

// A matrix of floats that are spread as the weights of a layer are: many
// near zero and few far from it, `size` at the most.
static void fill_matrix(struct nvfp4 *matrix, size_t rows, size_t length, float size)
{
    *matrix = (struct nvfp4){
        .elements = taken(nvfp4_elements_bytes(rows, length)),
        .scales = taken(nvfp4_scales_bytes(rows, length)),
        .rows = rows,
        .length = length,
    };
    for (size_t i = 0; i < rows * length; i++) {
        int sum = 0;

        for (int k = 0; k < 4; k++) {
            state = state * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
            sum += (int)(state >> 56);
        }
        floats[i] = (float)(sum - 510) * size / 510;
    }
    nvfp4_quantize_transposable(matrix, floats);
}

static void run_forward(void)
{
    model_forward(shares, vectors, &model, tokens, SEQUENCES, CONTEXT, memory);
}

static void run_back(void)
{
    model_back(&gradients, &model, tokens, targets, shares, vectors, SEQUENCES, CONTEXT, key,
               memory);
}

static float *floats_for(size_t rows, size_t length)
{
    return taken(rows * length * sizeof(float));
}

// The times are given for one place: one token of one sequence, through
// every block and to its shares, and from there back to the gradients of
// every weight.
void bench_model(void)
{
    model = (struct model){
        .shape = {.tokens = TOKENS, .width = WIDTH, .hidden = HIDDEN, .blocks = BLOCKS},
        .blocks = blocks,
    };
    for (size_t kind = 0; kind < MODEL_KINDS; kind++) {
        model.shape.terms[kind] = 1;
    }
    fill_matrix(&model.embedding[0], TOKENS, WIDTH, 1);
    fill_matrix(&model.output[0], TOKENS, WIDTH, 0.25f);
    for (size_t block = 0; block < BLOCKS; block++) {
        fill_matrix(&blocks[block].query[0], WIDTH, WIDTH, 0.25f);
        fill_matrix(&blocks[block].key[0], WIDTH, WIDTH, 0.25f);
        fill_matrix(&blocks[block].value[0], WIDTH, WIDTH, 0.25f);
        fill_matrix(&blocks[block].read[0], WIDTH, WIDTH, 0.125f);
        fill_matrix(&blocks[block].first[0], HIDDEN, WIDTH, 0.25f);
        fill_matrix(&blocks[block].second[0], WIDTH, HIDDEN, 0.125f);
    }
    for (size_t place = 0; place < PLACES; place++) {
        state = state * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
        tokens[place] = (uint32_t)(state >> 40) % TOKENS;
        targets[place] = (uint32_t)(state >> 20) % TOKENS;
    }
    gradients.embedding = floats_for(TOKENS, WIDTH);
    gradients.output = floats_for(TOKENS, WIDTH);
    for (size_t block = 0; block < BLOCKS; block++) {
        gradient_blocks[block] = (struct model_block_floats){
            .query = floats_for(WIDTH, WIDTH),
            .key = floats_for(WIDTH, WIDTH),
            .value = floats_for(WIDTH, WIDTH),
            .read = floats_for(WIDTH, WIDTH),
            .first = floats_for(HIDDEN, WIDTH),
            .second = floats_for(WIDTH, HIDDEN),
        };
    }
    shares = taken(PLACES * TOKENS * sizeof(float));
    vectors = taken((BLOCKS + 1) * PLACES * WIDTH * sizeof(float));
    memory = taken(model_back_bytes(&model.shape, SEQUENCES, CONTEXT));
    bench("model_forward, 4 of 256, width 256", run_forward, PLACES, 0);
    bench("model_back, 4 of 256, width 256", run_back, PLACES, 0);
}
