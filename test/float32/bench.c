// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "engine/float32.h"
#include "test/bench.h"

#include <stdint.h>

enum : size_t {
    // The vectors that a model of some size computes at a time and their
    // length, the places that attention reads from at a time, and the
    // tokens that a model tells apart, with the rows of them here.
    BATCH = 64,
    LENGTH = 4096,
    PLACES = 1024,
    TOKENS = 65536,
    ROWS = 16,
};

static_assert(PLACES * PLACES == TOKENS * ROWS);

static float values[BATCH * LENGTH];
static float others[BATCH * LENGTH];
static float results[BATCH * LENGTH];
static float normed[BATCH * LENGTH];
static float scales[BATCH];
static float scores[PLACES * PLACES];
static float shares[PLACES * PLACES];
static float gradients[PLACES * PLACES];
static float backs[PLACES * PLACES];
static float weights[BATCH * LENGTH];
static float means[BATCH * LENGTH];
static float mean_squares[BATCH * LENGTH];

// Floats as what a layer computes is spread: many near zero, few far from
// it, and of another size from one vector to the next. The scores are a
// few units apart, and the gradients are of either sign.
static void fill_floats(void)
{
    uint64_t state = 1;

    for (size_t i = 0; i < PLACES * PLACES; i++) {
        int sum = 0;

        for (int k = 0; k < 4; k++) {
            state = state * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
            sum += (int)(state >> 56);
        }
        scores[i] = (float)(sum - 510) / 64;
        gradients[i] = (float)(510 - (int)(state >> 24 & 1023)) / 4096;
        if (i < BATCH * LENGTH) {
            values[i] = (float)(sum - 510) * (float)(1 + i / LENGTH % 7) / 4096;
            others[i] = (float)(510 - (int)(state >> 40 & 1023)) / 256;
        }
    }
}

static void run_add(void)
{
    float32_add(results, values, others, BATCH * LENGTH);
}

static void run_square(void)
{
    float32_square(results, values, BATCH * LENGTH);
}

static void run_norm(void)
{
    float32_norm(results, scales, values, BATCH, LENGTH);
}

static void run_turn(void)
{
    float32_turn(results, values, BATCH, LENGTH, 0, BATCH, false);
}

static void run_softmax_places(void)
{
    float32_softmax(shares, scores, PLACES, PLACES, -3, false);
}

static void run_softmax_before(void)
{
    float32_softmax(shares, scores, PLACES, PLACES, -3, true);
}

static void run_softmax_tokens(void)
{
    float32_softmax(shares, scores, ROWS, TOKENS, 0, false);
}

static void run_square_back(void)
{
    float32_square_back(results, values, gradients, BATCH * LENGTH);
}

static void run_norm_back(void)
{
    float32_norm_back(results, normed, scales, gradients, BATCH, LENGTH);
}

static void run_softmax_back_places(void)
{
    float32_softmax_back(backs, shares, gradients, PLACES, PLACES, -3, false);
}

static void run_softmax_back_before(void)
{
    float32_softmax_back(backs, shares, gradients, PLACES, PLACES, -3, true);
}

static void run_adam(void)
{
    float32_adam(weights, means, mean_squares, gradients, BATCH * LENGTH, 0x1p-10f, 0.1f, 0.05f,
                 1e-12f);
}

// The times are given for one float of what a function writes. Of the
// rows in which a place reads from those before it, half of the scores
// count. The way back is given what the way forward wrote, and a step
// weights with their means from the step before.
void bench_float32(void)
{
    const size_t bytes = BATCH * LENGTH * sizeof(float);

    fill_floats();
    bench("float32_add, 64 of 4096", run_add, BATCH * LENGTH, bytes);
    bench("float32_square, 64 of 4096", run_square, BATCH * LENGTH, bytes);
    bench("float32_norm, 64 of 4096", run_norm, BATCH * LENGTH, bytes);
    bench("float32_turn, 64 of 4096", run_turn, BATCH * LENGTH, bytes);
    bench("float32_softmax, 1024 of 1024", run_softmax_places, PLACES * PLACES,
          PLACES * PLACES * sizeof(float));
    bench("float32_softmax, 1024 of 1024, before", run_softmax_before, PLACES * PLACES,
          PLACES * PLACES * sizeof(float));
    bench("float32_softmax, 16 of 65536", run_softmax_tokens, ROWS * TOKENS,
          ROWS * TOKENS * sizeof(float));
    bench("float32_square_back, 64 of 4096", run_square_back, BATCH * LENGTH, bytes);
    float32_norm(normed, scales, values, BATCH, LENGTH);
    bench("float32_norm_back, 64 of 4096", run_norm_back, BATCH * LENGTH, bytes);
    float32_softmax(shares, scores, PLACES, PLACES, -3, false);
    bench("float32_softmax_back, 1024 of 1024", run_softmax_back_places, PLACES * PLACES,
          PLACES * PLACES * sizeof(float));
    float32_softmax(shares, scores, PLACES, PLACES, -3, true);
    bench("float32_softmax_back, 1024 of 1024, before", run_softmax_back_before, PLACES * PLACES,
          PLACES * PLACES * sizeof(float));
    for (size_t i = 0; i < BATCH * LENGTH; i++) {
        weights[i] = others[i];
    }
    bench("float32_adam, 64 of 4096", run_adam, BATCH * LENGTH, bytes);
}
