// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Tests of the parts of fp.c. A sum, a difference, a product and a square
// are computed by the portable code or by the code for x86-64, and which
// of the two a call went to does not show in what it returns. So the two
// are compared here, number for number: the portable code, which nothing
// outside fp.c can call, against the functions of fp_x86_64.c. The sum
// and the difference are compared on every processor of x86-64, and the
// product where the processor has BMI2 and ADX.
//
// So this file is fp.c with tests after it. The functions that fp.c offers
// are renamed here, to leave the names to the library that the other tests
// call. In a build for x86-64 fp.c has no sum and no difference to offer,
// and calls those of the library as this file does.
#include "base/cpu.h"

#if !defined(CPU_X86_64)
#define fp_add fp_parts_add
#define fp_sub fp_parts_sub
#endif
#define fp_neg fp_parts_neg
#define fp_half fp_parts_half
#define fp_mul fp_parts_mul
#define fp_sqr fp_parts_sqr
#define fp_decode fp_parts_decode
#define fp_encode fp_parts_encode
#define fp_set fp_parts_set
#define fp_power fp_parts_power
#define fp_inv fp_parts_inv
#define fp_is_square fp_parts_is_square
#define fp_sqrt fp_parts_sqrt
#define fp_is_zero fp_parts_is_zero
#define fp_equal fp_parts_equal
#define fp_select fp_parts_select

#include "sqisign/field/fp.c"

#include "test/check.h"
#include "test/suites.h"

#if defined(CPU_X86_64)

enum {
    // Numbers that the two are compared on beside those made for their
    // limbs, and results in a row that each is fed with.
    DRAWN = 4000,
    FED = 2000,
    EDGES = 26,
    // Where the numbers stand that come out of a product as p and more.
    OVER = 13,
};

// Numbers below p, drawn by a rule: the next of a sequence of 64 bits in
// every limb, and what is left of it below FP_FOLD in the highest.
static uint64_t drawn_state = UINT64_C(0x9e3779b97f4a7c15);

static uint64_t drawn_limb(void)
{
    drawn_state ^= drawn_state << 13;
    drawn_state ^= drawn_state >> 7;
    drawn_state ^= drawn_state << 17;
    return drawn_state;
}

static void drawn(struct fp *a)
{
    for (size_t i = 0; i < FP_HIGH; i++) {
        a->limb[i] = drawn_limb();
    }
    a->limb[FP_HIGH] = drawn_limb() % FP_FOLD;
    // The prime itself is not drawn: its lowest limb would be all ones.
    a->limb[0] &= ~(uint64_t)1;
}

// p - a for a number that is not nothing, by the portable code.
static void negative(struct fp *negative, const struct fp *a)
{
    const struct fp zero = {0};

    fp_sub_portable(negative, &zero, a);
}

// The numbers at which a carry, a borrow or the prime is met: nothing,
// the least, the greatest, a number with every lower limb full or empty,
// and those whose product with p - 1 comes out of the reduction as p and
// a little more, before the prime is taken from it.
static void edges(struct fp edge[static EDGES])
{
    static const struct fp one = {{1}};
    size_t count = 0;

    edge[count++] = (struct fp){0};
    edge[count++] = one;
    edge[count++] = (struct fp){{2}};
    // p - 1, p - 2 and half of them.
    negative(&edge[count], &one);
    count++;
    negative(&edge[count], &edge[2]);
    count++;
    fp_half(&edge[count], &edge[3]);
    count++;
    // Ten limbs of ones under nothing, 2^640, and the highest limb full
    // over nothing.
    for (size_t i = 0; i < FP_HIGH; i++) {
        edge[count].limb[i] = UINT64_MAX;
    }
    edge[count++].limb[FP_HIGH] = 0;
    edge[count] = (struct fp){0};
    edge[count++].limb[FP_HIGH] = 1;
    edge[count] = (struct fp){0};
    edge[count++].limb[FP_HIGH] = FP_TOP;
    // One limb of ones among nothing, and one of nothing among ones.
    edge[count] = (struct fp){0};
    edge[count++].limb[5] = UINT64_MAX;
    for (size_t i = 0; i < FP_HIGH; i++) {
        edge[count].limb[i] = i == 5 ? 0 : UINT64_MAX;
    }
    edge[count++].limb[FP_HIGH] = FP_TOP;
    // One in Montgomery's form: a product with it is the other factor, so
    // every number here is also what a product comes to before its last
    // step.
    fp_set(&edge[count], 1);
    count++;
    // A number whose two limbs under the highest, folded, carry out of
    // their column: the ninth is full, and seventeen times the tenth is
    // all ones.
    edge[count] = (struct fp){0};
    edge[count].limb[8] = UINT64_MAX;
    edge[count].limb[9] = 1;
    for (size_t i = 0; i < 6; i++) {
        edge[count].limb[9] *= 2 - 17 * edge[count].limb[9];
    }
    CHECK(edge[count].limb[9] * 17 == 1);
    edge[count].limb[9] = 0 - edge[count].limb[9];
    count++;
    // What times p - 1 is p + s before the last step, for s from 1 on:
    // -s 2^704 modulo p, which is the negative of s in Montgomery's form.
    CHECK(count == OVER);
    for (uint64_t s = 1; count < EDGES; s++) {
        struct fp formed;

        fp_set(&formed, s);
        negative(&edge[count], &formed);
        count++;
    }
}

static bool same(const struct fp *a, const struct fp *b)
{
    return memcmp(a->limb, b->limb, sizeof a->limb) == 0;
}

// The product by the code for x86-64 where the processor has what that
// needs, and by the portable code where not.
static void product(struct fp *product, const struct fp *a, const struct fp *b, bool adx)
{
    if (adx) {
        fp_mul_x86_64(product, a, b);
    } else {
        fp_mul_portable(product, a, b);
    }
}

// The four operations by either code, with the result beside the
// operands, in the place of the first and in the place of the second. The
// product and the square are compared where `adx` says that the processor
// has their code.
static bool agree(const struct fp *a, const struct fp *b, bool adx)
{
    struct fp expected;
    struct fp got;
    bool right = true;

    fp_add_portable(&expected, a, b);
    fp_add(&got, a, b);
    right &= same(&got, &expected);
    got = *a;
    fp_add(&got, &got, b);
    right &= same(&got, &expected);
    got = *b;
    fp_add(&got, a, &got);
    right &= same(&got, &expected);

    fp_sub_portable(&expected, a, b);
    fp_sub(&got, a, b);
    right &= same(&got, &expected);
    got = *a;
    fp_sub(&got, &got, b);
    right &= same(&got, &expected);
    got = *b;
    fp_sub(&got, a, &got);
    right &= same(&got, &expected);
    if (!adx) {
        return right;
    }

    fp_mul_portable(&expected, a, b);
    fp_mul_x86_64(&got, a, b);
    right &= same(&got, &expected);
    got = *a;
    fp_mul_x86_64(&got, &got, b);
    right &= same(&got, &expected);
    got = *b;
    fp_mul_x86_64(&got, a, &got);
    right &= same(&got, &expected);

    fp_sqr_portable(&expected, a);
    fp_mul_x86_64(&got, a, a);
    right &= same(&got, &expected);
    got = *a;
    fp_mul_x86_64(&got, &got, &got);
    right &= same(&got, &expected);
    return right;
}

static void test_both(bool adx)
{
    static struct fp edge[EDGES];
    struct fp a;
    struct fp b;
    struct fp fed_portable;
    struct fp fed;
    bool right = true;

    edges(edge);
    for (size_t i = 0; i < EDGES; i++) {
        for (size_t j = 0; j < EDGES; j++) {
            CHECK(agree(&edge[i], &edge[j], adx));
        }
    }
    // The product of p - 1 and -2^704 is one, by way of p + 1.
    product(&a, &edge[3], &edge[OVER], adx);
    CHECK(same(&a, &edge[1]));
    for (size_t i = 0; i < DRAWN; i++) {
        drawn(&a);
        drawn(&b);
        right &= agree(&a, &b, adx) && agree(&a, &edge[i % EDGES], adx) &&
                 agree(&edge[i % EDGES], &b, adx);
    }
    CHECK(right);

    // Each fed with its own results, which stay those of the other.
    drawn(&fed);
    fed_portable = fed;
    right = true;
    for (size_t i = 0; i < FED; i++) {
        drawn(&b);
        product(&fed, &fed, &b, adx);
        fp_mul_portable(&fed_portable, &fed_portable, &b);
        fp_add(&fed, &fed, &fed);
        fp_add_portable(&fed_portable, &fed_portable, &fed_portable);
        fp_sub(&fed, &b, &fed);
        fp_sub_portable(&fed_portable, &b, &fed_portable);
        product(&fed, &fed, &fed, adx);
        fp_sqr_portable(&fed_portable, &fed_portable);
        right &= same(&fed, &fed_portable);
    }
    CHECK(right);
}

void test_sqisign_field_parts(void)
{
    test_both((cpu_features() & CPU_ADX) != 0);
}

#else

void test_sqisign_field_parts(void)
{
}

#endif
