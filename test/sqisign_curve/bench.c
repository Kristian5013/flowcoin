// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "sqisign/curve/curve.h"
#include "test/bench.h"

#include <stdlib.h>

// What a verification does on a curve: a basis from its hint, of the two
// orders that it asks for; the kernel of the challenge from a number of
// 256 bits; the isogeny of degree 2^256 from it; and a sum of two
// multiples of 402 bits. On the curve with A = 0, which takes no hint.

enum : size_t {
    NARROW = 258,
    WIDE = 402,
    CHALLENGE = 256,
};

static struct curve curve;
static struct curve_basis narrow;
static struct curve_basis wide;
static struct curve_point kernel;
static uint64_t numbers[2][CURVE_SCALAR_LIMBS];

static void basis_narrow(void)
{
    curve_basis_from_hint(&narrow, &curve, NARROW, 0);
}

static void basis_wide(void)
{
    curve_basis_from_hint(&wide, &curve, WIDE, 0);
}

static void ladder(void)
{
    if (!curve_ladder(&kernel, numbers[0], CHALLENGE, &narrow, &curve)) {
        abort();
    }
}

static void isogeny(void)
{
    struct curve next;

    if (!curve_isogeny(&next, &kernel, &curve, NARROW)) {
        abort();
    }
}

static void combine(void)
{
    struct curve_point sum;

    if (!curve_combine(&sum, numbers[0], numbers[1], WIDE, &wide, &curve)) {
        abort();
    }
}

static void twice(void)
{
    for (size_t i = 0; i < 256; i++) {
        curve_double(&wide.p, &wide.p, &curve);
    }
}

void bench_sqisign_curve(void)
{
    struct fp2 a;

    fp2_set(&a, 0);
    if (!curve_set(&curve, &a)) {
        abort();
    }
    for (size_t i = 0; i < CURVE_SCALAR_LIMBS; i++) {
        numbers[0][i] = UINT64_C(0x9e3779b97f4a7c15) * (i + 1);
        numbers[1][i] = UINT64_C(0xc2b2ae3d27d4eb4f) * (i + 3);
    }
    bench("curve_basis_from_hint, order 2^258", basis_narrow, 1, 0);
    bench("curve_basis_from_hint, order 2^402", basis_wide, 1, 0);
    bench("curve_ladder, 256 bits", ladder, 1, 0);
    bench("curve_isogeny, degree 2^256", isogeny, 1, 0);
    bench("curve_combine, 402 bits", combine, 1, 0);
    bench("curve_double", twice, 256, 0);
}
