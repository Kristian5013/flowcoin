// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "sqisign/theta/theta.h"

#include "test/check.h"
#include "test/sqisign_theta/vectors.h"
#include "test/suites.h"

#include <stdio.h>
#include <string.h>

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

enum { UNWRITTEN = 0x5c };

// The memory that the chains of the tests work in.
static struct theta_work work;

static struct fp2 element(const char *hex)
{
    uint8_t bytes[FP2_BYTES];
    struct fp2 a;

    memset(&a, UNWRITTEN, sizeof a);
    CHECK(unhex(bytes, sizeof bytes, hex) == sizeof bytes);
    CHECK(fp2_decode(&a, bytes));
    return a;
}

static struct curve curve_of(const char *hex)
{
    const struct fp2 a = element(hex);
    struct curve curve;

    CHECK(curve_set(&curve, &a));
    return curve;
}

// The point with the x that hex gives, or the point at infinity for an
// empty string, written with the numbers X : Z that a factor makes of
// it: every such pair is the point.
static struct curve_point point_of(const char *hex, uint64_t factor)
{
    struct curve_point p;
    struct fp2 scale;

    fp2_set(&p.x, 1);
    fp2_set(&p.z, 0);
    if (hex[0] != '\0') {
        p.x = element(hex);
        fp2_set(&p.z, 1);
    }
    fp2_set(&scale, factor);
    fp_set(&scale.im, factor / 3);
    fp2_mul(&p.x, &p.x, &scale);
    fp2_mul(&p.z, &p.z, &scale);
    return p;
}

// The chain of a vector, with its points written by the factors from
// `factor` on. Returns whether it is as the vector says.
static bool chain_is(const struct theta_vector *vector, uint64_t factor)
{
    const unsigned long failures = check_failures;
    const struct curve first = curve_of(vector->first);
    const struct curve second = curve_of(vector->second);
    struct curve_point kernel[4];
    struct curve codomain;
    struct curve before;
    struct fp2 expected;
    struct fp2 four;
    bool reached;

    for (size_t s = 0; s < 4; s++) {
        kernel[s] = point_of(vector->kernel[s], factor == 1 ? 1 : factor + 5 * s);
    }
    // What the memory holds before a chain means nothing to it.
    memset(&work, (int)(UNWRITTEN + factor), sizeof work);
    memset(&codomain, UNWRITTEN, sizeof codomain);
    before = codomain;
    reached = theta_chain(&codomain, &work, &first, &second, kernel, vector->length);
    CHECK(reached == (vector->codomain[0] != '\0'));
    if (reached && vector->codomain[0] != '\0') {
        expected = element(vector->codomain);
        CHECK(fp2_equal(&codomain.a, &expected));
        // (A + 2) / 4 beside it.
        fp2_add(&four, &codomain.a24, &codomain.a24);
        fp2_add(&four, &four, &four);
        fp2_set(&expected, 2);
        fp2_add(&expected, &expected, &codomain.a);
        CHECK(fp2_equal(&four, &expected));
    }
    if (!reached) {
        CHECK(memcmp(&codomain, &before, sizeof codomain) == 0);
    }
    return check_failures == failures;
}

// The answers of the model: the kernels of signatures, as they are and
// changed.
static void test_vectors(void)
{
    size_t reached = 0;

    for (size_t v = 0; v < COUNT(theta_vectors); v++) {
        const struct theta_vector *vector = &theta_vectors[v];

        // Points with Z of one, and with other numbers.
        if (!chain_is(vector, v % 2 == 0 ? 1 : 7 + v)) {
            printf("  on chain %zu, %s\n", v, vector->what);
        }
        reached += vector->codomain[0] != '\0';
    }
    if (!chain_is(&theta_vectors[0], 1000) || !chain_is(&theta_vectors[1], 1)) {
        printf("  on a chain with its points written otherwise\n");
    }
    CHECK(reached == 16 && COUNT(theta_vectors) == 70);
    // The numbers of theta.h, written here once more, and the levels
    // that the lengths up to the longest need.
    CHECK(THETA_LENGTH == 400 && THETA_LADDERS == 6 && THETA_KEPT == 10);
    CHECK(THETA_VECTORS_LADDERS == 6 && THETA_VECTORS_KEPT == 10);
}

static void run_length(void *argument)
{
    const struct theta_vector *vector = &theta_vectors[0];
    const struct curve first = curve_of(vector->first);
    const struct curve second = curve_of(vector->second);
    struct curve_point kernel[4];
    struct curve codomain;
    bool reached;

    for (size_t s = 0; s < 4; s++) {
        kernel[s] = point_of(vector->kernel[s], 1);
    }
    reached = theta_chain(&codomain, &work, &first, &second, kernel, *(const size_t *)argument);
    (void)reached;
}

// A chain has two steps at least, and no more than the longest: another
// length is a mistake of the caller.
static void test_lengths(void)
{
    static const size_t wrong[] = {0, 1, THETA_LENGTH + 1, 2 * THETA_LENGTH};
    size_t length;

    length = 2;
    CHECK(!check_aborts(run_length, &length));
    length = THETA_LENGTH;
    CHECK(!check_aborts(run_length, &length));
    for (size_t i = 0; i < COUNT(wrong); i++) {
        length = wrong[i];
        CHECK(check_aborts(run_length, &length));
    }
}

static void run_chain(void *argument)
{
    CHECK(chain_is(&theta_vectors[*(const size_t *)argument], 1));
}

// The stack that a chain takes stays below 32 KiB, as that of every
// function of the product does on the processor: what is more than that
// lies in the memory that its caller gives it.
static void test_stack(void)
{
    enum : size_t { MOST = 32 * 1024 };
    size_t v = 0;

    CHECK(check_stack(run_chain, &v).len < MOST);
}

void test_sqisign_theta(void)
{
    test_vectors();
    test_lengths();
    test_stack();
}
