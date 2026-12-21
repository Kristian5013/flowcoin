// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "bench.h"
#include "nvfp4.h"

#include <stdlib.h>

enum : size_t {
    // The vectors of a layer and their length, as a model of some size has
    // them; the vectors that one of them is multiplied with at a time, and
    // short vectors, as the heads of attention have them.
    LAYER = 1024,
    LENGTH = 4096,
    BATCH = 64,
    HEADS = 256,
    SHORT = 64,
    // The most sums that a product has here.
    SUMS = BATCH * BATCH > HEADS * HEADS ? BATCH * BATCH : HEADS * HEADS,
};

// A matrix with the memory of its arrays.
struct slot {
    struct nvfp4 matrix;
    uint8_t elements[LAYER * LENGTH / 2];
    uint8_t scales[LAYER * LENGTH / NVFP4_BLOCK];
};

static struct slot layer;
static struct slot batch;
static float floats[LAYER * LENGTH];
static int64_t sums[SUMS];
static float product[SUMS];
static const struct nvfp4 *left;
static const struct nvfp4 *right;

// Floats as the weights of a layer are spread: many near zero, few far
// from it, and of another size from one vector to the next.
static void fill_floats(void)
{
    uint64_t state = 1;

    for (size_t i = 0; i < LAYER * LENGTH; i++) {
        int sum = 0;

        for (int k = 0; k < 4; k++) {
            state = state * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
            sum += (int)(state >> 56);
        }
        floats[i] = (float)(sum - 510) * (float)(1 + i / LENGTH % 7) / 4096;
    }
}

static struct nvfp4 *quantized(struct slot *slot, size_t rows, size_t length)
{
    slot->matrix = (struct nvfp4){
        .elements = slot->elements,
        .scales = slot->scales,
        .rows = rows,
        .length = length,
    };
    nvfp4_quantize(&slot->matrix, floats);
    return &slot->matrix;
}

static void run_sums(void)
{
    nvfp4_sums(sums, left, right);
}

static void run_product(void)
{
    nvfp4_product(product, left, right);
}

static void run_quantize(void)
{
    nvfp4_quantize(&batch.matrix, floats);
}

static void run_valid(void)
{
    if (!nvfp4_valid(&batch.matrix)) {
        abort();
    }
}

static void run_values(void)
{
    nvfp4_values(floats, &batch.matrix);
}

// The time of a product is given for one multiplication of two elements,
// of which a product of r by s vectors of n elements has r * s * n.
void bench_nvfp4(void)
{
    fill_floats();
    left = quantized(&batch, BATCH, LENGTH);
    right = quantized(&layer, BATCH, LENGTH);
    bench("nvfp4_sums, 64 x 64 of 4096", run_sums, BATCH * BATCH * LENGTH, 0);
    bench("nvfp4_product, 64 x 64 of 4096", run_product, BATCH * BATCH * LENGTH, 0);
    // A layer with one vector, and one vector with a layer.
    left = quantized(&layer, LAYER, LENGTH);
    right = quantized(&batch, 1, LENGTH);
    bench("nvfp4_sums, 1024 x 1 of 4096", run_sums, LAYER * LENGTH, 0);
    left = &batch.matrix;
    right = &layer.matrix;
    bench("nvfp4_sums, 1 x 1024 of 4096", run_sums, LAYER * LENGTH, 0);

    left = quantized(&batch, HEADS, SHORT);
    right = quantized(&layer, HEADS, SHORT);
    bench("nvfp4_sums, 256 x 256 of 64", run_sums, HEADS * HEADS * SHORT, 0);
    bench("nvfp4_product, 256 x 256 of 64", run_product, HEADS * HEADS * SHORT, 0);

    // By the element, and by the byte of the floats.
    quantized(&batch, BATCH, LENGTH);
    bench("nvfp4_quantize, 64 of 4096", run_quantize, BATCH * LENGTH,
          BATCH * LENGTH * sizeof(float));
    bench("nvfp4_valid, 64 of 4096", run_valid, BATCH * LENGTH, 0);
    bench("nvfp4_values, 64 of 4096", run_values, BATCH * LENGTH,
          BATCH * LENGTH * sizeof(float));
}
