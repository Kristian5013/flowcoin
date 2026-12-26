// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "sqisign/field/fp2.h"
#include "test/bench.h"

#include <stdlib.h>

// What everything of SQIsign is counted in: a sum, a difference, a product
// and a square modulo p, a product and a square in F_p^2, and the power
// that an inverse, a root and the question whether a number is a square
// each take once.

enum { MANY = 1024 };

static struct fp a;
static struct fp b;
static struct fp2 a2;
static struct fp2 b2;

static void mul(void)
{
    for (size_t i = 0; i < MANY; i++) {
        fp_mul(&a, &a, &b);
    }
}

static void sqr(void)
{
    for (size_t i = 0; i < MANY; i++) {
        fp_sqr(&a, &a);
    }
}

static void add(void)
{
    for (size_t i = 0; i < MANY; i++) {
        fp_add(&a, &a, &b);
    }
}

static void sub(void)
{
    for (size_t i = 0; i < MANY; i++) {
        fp_sub(&a, &a, &b);
    }
}

static void power(void)
{
    fp_power(&a, &a);
}

static void mul2(void)
{
    for (size_t i = 0; i < MANY; i++) {
        fp2_mul(&a2, &a2, &b2);
    }
}

static void sqr2(void)
{
    for (size_t i = 0; i < MANY; i++) {
        fp2_sqr(&a2, &a2);
    }
}

static void inv2(void)
{
    fp2_inv(&a2, &a2);
}

#if defined(CPU_X86_64)

// The product for the processors that have BMI2 and ADX, by its name: what
// the call through fp_mul() costs beside it shows in the line above.
static void mul_x86_64(void)
{
    for (size_t i = 0; i < MANY; i++) {
        fp_mul_x86_64(&a, &a, &b);
    }
}

#endif

static void sqrt2(void)
{
    fp2_sqr(&a2, &a2);
    fp2_sqrt(&a2, &a2);
}

void bench_sqisign_field(void)
{
    uint8_t bytes[FP2_BYTES];

    for (size_t i = 0; i < sizeof bytes; i++) {
        bytes[i] = (uint8_t)(167 * i + 13);
    }
    // Two numbers below 2^668, which is below p.
    bytes[FP_BYTES - 1] &= 0x0f;
    bytes[FP2_BYTES - 1] &= 0x0f;
    if (!fp2_decode(&a2, bytes) || !fp_decode(&a, bytes) || !fp_decode(&b, bytes + FP_BYTES)) {
        abort();
    }
    fp2_sqr(&b2, &a2);
    bench("fp_add", add, MANY, 0);
    bench("fp_sub", sub, MANY, 0);
    bench("fp_mul", mul, MANY, 0);
    bench("fp_sqr", sqr, MANY, 0);
    bench("fp_power", power, 1, 0);
    bench("fp2_mul", mul2, MANY, 0);
    bench("fp2_sqr", sqr2, MANY, 0);
    bench("fp2_inv", inv2, 1, 0);
    bench("fp2_sqrt, of a square", sqrt2, 1, 0);
#if defined(CPU_X86_64)
    if (cpu_features() & CPU_ADX) {
        bench("fp_mul_x86_64", mul_x86_64, MANY, 0);
    }
#endif
}
