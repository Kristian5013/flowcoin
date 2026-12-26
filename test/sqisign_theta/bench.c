// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "sqisign/theta/theta.h"
#include "test/bench.h"
#include "test/sqisign_theta/vectors.h"

#include <stdlib.h>

// The isogeny in dimension two of a verification: the chain of 400 steps
// from the kernel of a signature of the known answers.

static struct theta_work work;
static struct curve curves[2];
static struct curve_point kernel[4];

// An element from its bytes in hex, which the answers are written in.
static struct fp2 element(const char *hex)
{
    uint8_t bytes[FP2_BYTES];
    struct fp2 a;

    for (size_t i = 0; i < 2 * sizeof bytes; i++) {
        const char digit = hex[i];
        const uint8_t value = (uint8_t)(digit >= 'a' ? digit - 'a' + 10 : digit - '0');

        bytes[i / 2] = (uint8_t)(i % 2 == 0 ? value << 4 : bytes[i / 2] | value);
    }
    if (!fp2_decode(&a, bytes)) {
        abort();
    }
    return a;
}

static void chain(void)
{
    struct curve codomain;

    if (!theta_chain(&codomain, &work, &curves[0], &curves[1], kernel, THETA_LENGTH)) {
        abort();
    }
}

void bench_sqisign_theta(void)
{
    const struct theta_vector *vector = &theta_vectors[0];
    const struct fp2 first = element(vector->first);
    const struct fp2 second = element(vector->second);

    if (!curve_set(&curves[0], &first) || !curve_set(&curves[1], &second)) {
        abort();
    }
    for (size_t s = 0; s < 4; s++) {
        kernel[s].x = element(vector->kernel[s]);
        fp2_set(&kernel[s].z, 1);
    }
    bench("theta_chain, 400 steps", chain, 1, 0);
}
