// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "sqisign/field/fp2.h"

#include "base/bytes.h"
#include "crypto/keccak.h"
#include "test/check.h"
#include "test/sqisign_field/vectors.h"
#include "test/suites.h"

#include <stdio.h>
#include <string.h>

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

enum : size_t {
    // Every output of a call is followed by this many bytes that hold
    // UNWRITTEN before it. One that no longer does was written by mistake.
    GUARD = 16,
    // How many times the laws of a field are tried on drawn elements.
    DRAWN = 150,
};

enum { UNWRITTEN = 0x5c };

static bool unwritten(const uint8_t *bytes, size_t len)
{
    return all_bytes(bytes, len, UNWRITTEN);
}

// The element that 84 bytes in hex are.
static struct fp number(const char *hex)
{
    uint8_t bytes[FP_BYTES];
    struct fp a;

    memset(&a, UNWRITTEN, sizeof a);
    CHECK(unhex(bytes, sizeof bytes, hex) == sizeof bytes);
    CHECK(fp_decode(&a, bytes));
    return a;
}

static struct fp2 number2(const char *hex)
{
    uint8_t bytes[FP2_BYTES];
    struct fp2 a;

    memset(&a, UNWRITTEN, sizeof a);
    CHECK(unhex(bytes, sizeof bytes, hex) == sizeof bytes);
    CHECK(fp2_decode(&a, bytes));
    return a;
}

// Checks that an element is the number that hex gives, by its bytes,
// which are written into their 84 and no further.
static void fp_is(const struct fp *a, const char *hex, const char *what, int line)
{
    uint8_t expected[FP_BYTES];
    uint8_t bytes[FP_BYTES + GUARD];

    CHECK(unhex(expected, sizeof expected, hex) == sizeof expected);
    memset(bytes, UNWRITTEN, sizeof bytes);
    fp_encode(bytes, a);
    CHECK(unwritten(bytes + FP_BYTES, GUARD));
    check_bytes(bytes, expected, FP_BYTES, what, __FILE__, line);
}

static void fp2_is(const struct fp2 *a, const char *hex, const char *what, int line)
{
    uint8_t expected[FP2_BYTES];
    uint8_t bytes[FP2_BYTES + GUARD];

    CHECK(unhex(expected, sizeof expected, hex) == sizeof expected);
    memset(bytes, UNWRITTEN, sizeof bytes);
    fp2_encode(bytes, a);
    CHECK(unwritten(bytes + FP2_BYTES, GUARD));
    check_bytes(bytes, expected, FP2_BYTES, what, __FILE__, line);
}

#define FP_IS(a, hex) fp_is(a, hex, #a " == " #hex, __LINE__)
#define FP2_IS(a, hex) fp2_is(a, hex, #a " == " #hex, __LINE__)

// Drawn element `n` of F_p: 84 bytes of SHAKE256 with the highest four
// bits cleared, which is a number below 2^668 and so below p.
static struct fp drawn(uint32_t n)
{
    static const char label[] = "FlowCoin sqisign field test laws";
    uint8_t named[sizeof label - 1 + 4];
    uint8_t bytes[FP_BYTES];
    struct fp a;

    memcpy(named, label, sizeof label - 1);
    store32_le(named + sizeof label - 1, n);
    shake256(bytes, sizeof bytes, named, sizeof named);
    bytes[FP_BYTES - 1] &= 0x0f;
    CHECK(fp_decode(&a, bytes));
    return a;
}

static struct fp2 drawn2(uint32_t n)
{
    return (struct fp2){.re = drawn(2 * n), .im = drawn(2 * n + 1)};
}

// The answers of the model for F_p, with the result of every operation
// written over each of its operands as well.
static void test_fp_vectors(void)
{
    for (size_t v = 0; v < COUNT(fp_vectors); v++) {
        const struct fp_vector *vector = &fp_vectors[v];
        const unsigned long failures = check_failures;
        const struct fp a = number(vector->a);
        const struct fp b = number(vector->b);
        struct fp result;
        struct fp over;
        struct fp check;

        // What comes from bytes goes back to the same bytes.
        FP_IS(&a, vector->a);
        FP_IS(&b, vector->b);

        fp_add(&result, &a, &b);
        FP_IS(&result, vector->sum);
        over = a;
        fp_add(&over, &over, &b);
        FP_IS(&over, vector->sum);
        over = b;
        fp_add(&over, &a, &over);
        FP_IS(&over, vector->sum);

        fp_sub(&result, &a, &b);
        FP_IS(&result, vector->difference);
        over = a;
        fp_sub(&over, &over, &b);
        FP_IS(&over, vector->difference);
        over = b;
        fp_sub(&over, &a, &over);
        FP_IS(&over, vector->difference);

        fp_mul(&result, &a, &b);
        FP_IS(&result, vector->product);
        over = a;
        fp_mul(&over, &over, &b);
        FP_IS(&over, vector->product);
        over = b;
        fp_mul(&over, &a, &over);
        FP_IS(&over, vector->product);

        fp_sqr(&result, &a);
        FP_IS(&result, vector->square);
        over = a;
        fp_sqr(&over, &over);
        FP_IS(&over, vector->square);
        // A product of an element with itself, in one place, is its square.
        over = a;
        fp_mul(&over, &over, &over);
        FP_IS(&over, vector->square);

        fp_neg(&result, &a);
        FP_IS(&result, vector->negative);
        over = a;
        fp_neg(&over, &over);
        FP_IS(&over, vector->negative);

        fp_half(&result, &a);
        FP_IS(&result, vector->half);
        over = a;
        fp_half(&over, &over);
        FP_IS(&over, vector->half);

        fp_power(&result, &a);
        FP_IS(&result, vector->power);
        over = a;
        fp_power(&over, &over);
        FP_IS(&over, vector->power);

        fp_inv(&result, &a);
        FP_IS(&result, vector->inverse);
        over = a;
        fp_inv(&over, &over);
        FP_IS(&over, vector->inverse);

        CHECK(fp_is_square(&a) == vector->is_square);
        fp_sqrt(&result, &a);
        FP_IS(&result, vector->root);
        over = a;
        fp_sqrt(&over, &over);
        FP_IS(&over, vector->root);
        // The power that is a root of a square is a root of minus the
        // number where the number is no square.
        fp_sqr(&check, &result);
        if (!vector->is_square) {
            fp_neg(&check, &check);
        }
        CHECK(fp_equal(&check, &a));
        if (check_failures != failures) {
            printf("  in the numbers %zu\n", v);
        }
    }
}

// Bytes that are no number of the field, and numbers of 64 bits.
static void test_fp_numbers(void)
{
    static const uint64_t small[] = {0, 1, 2, 255, 256, UINT32_MAX, UINT64_C(1) << 32,
                                     UINT64_C(1) << 63, UINT64_MAX};
    uint8_t bytes[FP_BYTES];
    uint8_t expected[FP_BYTES + GUARD];
    struct fp a;
    struct fp before;

    for (size_t v = 0; v < COUNT(fp_not_numbers); v++) {
        CHECK(unhex(bytes, sizeof bytes, fp_not_numbers[v]) == sizeof bytes);
        memset(&a, UNWRITTEN, sizeof a);
        before = a;
        CHECK(!fp_decode(&a, bytes));
        CHECK(memcmp(&a, &before, sizeof a) == 0);
    }
    // The prime itself is the first that is none: its bytes are 80 of
    // all ones and ff ff ff 10. One less is a number.
    memset(bytes, 0xff, sizeof bytes);
    bytes[FP_BYTES - 1] = 0x10;
    CHECK(!fp_decode(&a, bytes));
    bytes[0] = 0xfe;
    CHECK(fp_decode(&a, bytes));
    memset(expected, UNWRITTEN, sizeof expected);
    fp_encode(expected, &a);
    CHECK_BYTES(expected, bytes, sizeof bytes);
    CHECK(unwritten(expected + FP_BYTES, GUARD));

    for (size_t v = 0; v < COUNT(small); v++) {
        fp_set(&a, small[v]);
        memset(expected, UNWRITTEN, sizeof expected);
        fp_encode(expected, &a);
        CHECK(load64_le(expected) == small[v]);
        CHECK(all_bytes(expected + 8, FP_BYTES - 8, 0) && unwritten(expected + FP_BYTES, GUARD));
        CHECK(fp_is_zero(&a) == (small[v] == 0));
    }
    // The numbers of fp.h and fp2.h, written here once more.
    CHECK(FP_LIMBS == 11 && FP_BYTES == 84 && FP2_BYTES == 168);
    CHECK(sizeof(struct fp) == 88 && sizeof(struct fp2) == 176);
}

// The laws of a field on drawn elements.
static void test_fp_laws(void)
{
    struct fp zero;
    struct fp one;

    fp_set(&zero, 0);
    fp_set(&one, 1);
    for (uint32_t n = 0; n < DRAWN; n++) {
        const struct fp a = drawn(3 * n);
        const struct fp b = drawn(3 * n + 1);
        const struct fp c = drawn(3 * n + 2);
        struct fp left;
        struct fp right;
        struct fp other;

        fp_add(&left, &a, &b);
        fp_add(&right, &b, &a);
        CHECK(fp_equal(&left, &right));
        fp_add(&left, &left, &c);
        fp_add(&right, &b, &c);
        fp_add(&right, &a, &right);
        CHECK(fp_equal(&left, &right));
        fp_sub(&left, &a, &b);
        fp_add(&left, &left, &b);
        CHECK(fp_equal(&left, &a));
        fp_neg(&left, &a);
        fp_add(&left, &left, &a);
        CHECK(fp_equal(&left, &zero) && fp_is_zero(&left));
        fp_half(&left, &a);
        fp_add(&left, &left, &left);
        CHECK(fp_equal(&left, &a));

        fp_mul(&left, &a, &b);
        fp_mul(&right, &b, &a);
        CHECK(fp_equal(&left, &right));
        fp_mul(&left, &left, &c);
        fp_mul(&right, &b, &c);
        fp_mul(&right, &a, &right);
        CHECK(fp_equal(&left, &right));
        fp_add(&left, &b, &c);
        fp_mul(&left, &a, &left);
        fp_mul(&right, &a, &b);
        fp_mul(&other, &a, &c);
        fp_add(&right, &right, &other);
        CHECK(fp_equal(&left, &right));
        fp_mul(&left, &a, &one);
        CHECK(fp_equal(&left, &a));
        fp_mul(&left, &a, &zero);
        CHECK(fp_is_zero(&left));
        fp_sqr(&left, &a);
        fp_mul(&right, &a, &a);
        CHECK(fp_equal(&left, &right));

        // The inverse, and the power that it is made of.
        fp_inv(&left, &a);
        fp_mul(&right, &left, &a);
        CHECK(fp_equal(&right, &one));
        fp_power(&right, &a);
        fp_sqr(&right, &right);
        fp_sqr(&right, &right);
        fp_mul(&right, &right, &a);
        CHECK(fp_equal(&left, &right));
        // A square has a root, and the root is one of the two.
        fp_sqr(&left, &a);
        CHECK(fp_is_square(&left));
        fp_sqrt(&right, &left);
        fp_neg(&other, &right);
        CHECK(fp_equal(&right, &a) || fp_equal(&other, &a));
        // Of a number and minus it, one is a square: -1 is none.
        fp_neg(&other, &a);
        CHECK(fp_is_square(&a) != fp_is_square(&other));
    }
    fp_inv(&one, &one);
    FP_IS(&one, fp_vectors[1].a);
    fp_inv(&zero, &zero);
    CHECK(fp_is_zero(&zero) && fp_is_square(&zero));
}

// What is equal, what is zero and what is chosen, limb by limb.
static void test_fp_limbs(void)
{
    struct fp a;
    struct fp b;
    struct fp chosen;

    for (size_t i = 0; i < FP_LIMBS; i++) {
        a.limb[i] = UINT64_C(0xaaaaaaaa00000000) + i;
        b.limb[i] = UINT64_C(0x5555555500000000) + 16 * i;
    }
    fp_select(&chosen, &a, &b, false);
    CHECK(memcmp(&chosen, &a, sizeof a) == 0);
    fp_select(&chosen, &a, &b, true);
    CHECK(memcmp(&chosen, &b, sizeof b) == 0);
    // Over either operand.
    chosen = a;
    fp_select(&chosen, &chosen, &b, true);
    CHECK(memcmp(&chosen, &b, sizeof b) == 0);
    chosen = b;
    fp_select(&chosen, &a, &chosen, false);
    CHECK(memcmp(&chosen, &a, sizeof a) == 0);

    CHECK(fp_equal(&a, &a) && !fp_equal(&a, &b));
    for (size_t i = 0; i < FP_LIMBS; i++) {
        for (unsigned bit = 0; bit < 64; bit += 63) {
            struct fp other = a;
            struct fp nothing = {0};

            other.limb[i] ^= UINT64_C(1) << bit;
            CHECK(!fp_equal(&a, &other) && !fp_equal(&other, &a));
            CHECK(fp_is_zero(&nothing));
            nothing.limb[i] = UINT64_C(1) << bit;
            CHECK(!fp_is_zero(&nothing));
        }
    }
}

// Bytes are read and written in their 84, with memory that may not be
// touched behind them and then before them.
static void test_fp_fenced(void)
{
    for (int before = 0; before < 2; before++) {
        struct check_piece piece = check_piece(FP_BYTES, before != 0);
        struct check_piece pair = check_piece(FP2_BYTES, before != 0);
        uint8_t bytes[FP2_BYTES];
        struct fp a;
        struct fp2 b;

        CHECK(unhex(bytes, FP_BYTES, fp_vectors[40].a) == FP_BYTES);
        memcpy(piece.at, bytes, FP_BYTES);
        CHECK(fp_decode(&a, piece.at));
        memset(piece.at, UNWRITTEN, FP_BYTES);
        fp_encode(piece.at, &a);
        CHECK_BYTES(piece.at, bytes, FP_BYTES);
        // And bytes that are refused.
        memset(piece.at, 0xff, FP_BYTES);
        CHECK(!fp_decode(&a, piece.at));

        CHECK(unhex(bytes, FP2_BYTES, fp2_vectors[40].a) == FP2_BYTES);
        memcpy(pair.at, bytes, FP2_BYTES);
        CHECK(fp2_decode(&b, pair.at));
        memset(pair.at, UNWRITTEN, FP2_BYTES);
        fp2_encode(pair.at, &b);
        CHECK_BYTES(pair.at, bytes, FP2_BYTES);
        check_piece_free(&piece);
        check_piece_free(&pair);
    }
}

// The answers of the model for F_p^2, with the result of every operation
// written over each of its operands as well.
static void test_fp2_vectors(void)
{
    for (size_t v = 0; v < COUNT(fp2_vectors); v++) {
        const struct fp2_vector *vector = &fp2_vectors[v];
        const unsigned long failures = check_failures;
        const struct fp2 a = number2(vector->a);
        const struct fp2 b = number2(vector->b);
        struct fp2 result;
        struct fp2 over;
        struct fp2 check;

        FP2_IS(&a, vector->a);
        FP2_IS(&b, vector->b);

        fp2_add(&result, &a, &b);
        FP2_IS(&result, vector->sum);
        over = a;
        fp2_add(&over, &over, &b);
        FP2_IS(&over, vector->sum);
        over = b;
        fp2_add(&over, &a, &over);
        FP2_IS(&over, vector->sum);

        fp2_sub(&result, &a, &b);
        FP2_IS(&result, vector->difference);
        over = a;
        fp2_sub(&over, &over, &b);
        FP2_IS(&over, vector->difference);
        over = b;
        fp2_sub(&over, &a, &over);
        FP2_IS(&over, vector->difference);

        fp2_mul(&result, &a, &b);
        FP2_IS(&result, vector->product);
        over = a;
        fp2_mul(&over, &over, &b);
        FP2_IS(&over, vector->product);
        over = b;
        fp2_mul(&over, &a, &over);
        FP2_IS(&over, vector->product);

        fp2_sqr(&result, &a);
        FP2_IS(&result, vector->square);
        over = a;
        fp2_sqr(&over, &over);
        FP2_IS(&over, vector->square);
        over = a;
        fp2_mul(&over, &over, &over);
        FP2_IS(&over, vector->square);

        fp2_inv(&result, &a);
        FP2_IS(&result, vector->inverse);
        over = a;
        fp2_inv(&over, &over);
        FP2_IS(&over, vector->inverse);

        // The root of the square is the one that the specification
        // chooses, which is a or minus a.
        fp2_sqr(&result, &a);
        CHECK(fp2_is_square(&result));
        fp2_sqrt(&check, &result);
        FP2_IS(&check, vector->root_of_square);
        fp2_sqrt(&result, &result);
        FP2_IS(&result, vector->root_of_square);
        fp2_neg(&over, &check);
        CHECK(fp2_equal(&check, &a) || fp2_equal(&over, &a));

        // What comes out for a itself is its root if it has one.
        CHECK(fp2_is_square(&a) == vector->is_square);
        fp2_sqrt(&result, &a);
        FP2_IS(&result, vector->root);
        fp2_sqr(&check, &result);
        CHECK(fp2_equal(&check, &a) == vector->is_square);

        CHECK(fp2_less(&a, &b) == vector->less);
        CHECK(!fp2_less(&a, &a) && !(fp2_less(&a, &b) && fp2_less(&b, &a)));
        CHECK(fp2_less(&a, &b) || fp2_less(&b, &a) || fp2_equal(&a, &b));
        if (check_failures != failures) {
            printf("  in the elements %zu\n", v);
        }
    }
}

// The laws of a field on drawn elements of F_p^2, and what is its own.
static void test_fp2_laws(void)
{
    struct fp2 zero;
    struct fp2 one;
    struct fp2 i;

    fp2_set(&zero, 0);
    fp2_set(&one, 1);
    i = (struct fp2){.re = zero.re, .im = one.re};
    for (uint32_t n = 0; n < DRAWN; n++) {
        const struct fp2 a = drawn2(1000 + 3 * n);
        const struct fp2 b = drawn2(1000 + 3 * n + 1);
        const struct fp2 c = drawn2(1000 + 3 * n + 2);
        struct fp2 left;
        struct fp2 right;
        struct fp2 other;

        fp2_add(&left, &a, &b);
        fp2_add(&right, &b, &a);
        CHECK(fp2_equal(&left, &right));
        fp2_sub(&left, &a, &b);
        fp2_add(&left, &left, &b);
        CHECK(fp2_equal(&left, &a));
        fp2_neg(&left, &a);
        fp2_add(&left, &left, &a);
        CHECK(fp2_is_zero(&left) && fp2_equal(&left, &zero));
        fp2_half(&left, &a);
        fp2_add(&left, &left, &left);
        CHECK(fp2_equal(&left, &a));

        fp2_mul(&left, &a, &b);
        fp2_mul(&right, &b, &a);
        CHECK(fp2_equal(&left, &right));
        fp2_mul(&left, &left, &c);
        fp2_mul(&right, &b, &c);
        fp2_mul(&right, &a, &right);
        CHECK(fp2_equal(&left, &right));
        fp2_add(&left, &b, &c);
        fp2_mul(&left, &a, &left);
        fp2_mul(&right, &a, &b);
        fp2_mul(&other, &a, &c);
        fp2_add(&right, &right, &other);
        CHECK(fp2_equal(&left, &right));
        fp2_mul(&left, &a, &one);
        CHECK(fp2_equal(&left, &a));
        fp2_sqr(&left, &a);
        fp2_mul(&right, &a, &a);
        CHECK(fp2_equal(&left, &right));
        fp2_inv(&left, &a);
        fp2_mul(&left, &left, &a);
        CHECK(fp2_equal(&left, &one));

        // i times x + iy is -y + ix.
        fp2_mul(&left, &i, &a);
        fp_neg(&right.re, &a.im);
        right.im = a.re;
        CHECK(fp2_equal(&left, &right));
    }
    // i squared is minus one, zero has zero for its inverse, and the
    // number of 64 bits has no part with i.
    fp2_sqr(&i, &i);
    fp2_add(&i, &i, &one);
    CHECK(fp2_is_zero(&i));
    fp2_inv(&zero, &zero);
    CHECK(fp2_is_zero(&zero) && fp2_is_square(&zero));
    fp2_set(&one, UINT64_MAX);
    CHECK(fp_is_zero(&one.im) && !fp_is_zero(&one.re) && !fp2_is_zero(&one));
}

// What is equal, zero, chosen and exchanged, part by part.
static void test_fp2_parts(void)
{
    const struct fp2 a = drawn2(5000);
    const struct fp2 b = drawn2(5001);
    const struct fp2 nothing = {0};
    struct fp2 other;
    struct fp2 one;
    struct fp2 two;
    uint8_t bytes[FP2_BYTES];
    uint8_t refused[FP_BYTES];

    other = a;
    other.re = b.re;
    CHECK(!fp2_equal(&a, &other) && fp2_equal(&a, &a));
    other = a;
    other.im = b.im;
    CHECK(!fp2_equal(&a, &other));
    other = nothing;
    CHECK(fp2_is_zero(&other));
    other.re = a.re;
    CHECK(!fp2_is_zero(&other));
    other = nothing;
    other.im = a.im;
    CHECK(!fp2_is_zero(&other));

    fp2_select(&other, &a, &b, false);
    CHECK(fp2_equal(&other, &a));
    fp2_select(&other, &a, &b, true);
    CHECK(fp2_equal(&other, &b));
    one = a;
    two = b;
    fp2_swap(&one, &two, false);
    CHECK(fp2_equal(&one, &a) && fp2_equal(&two, &b));
    fp2_swap(&one, &two, true);
    CHECK(fp2_equal(&one, &b) && fp2_equal(&two, &a));

    // The bytes of an element are those of its parts, the part with i
    // last, and bytes with either part no number are no element.
    fp2_encode(bytes, &a);
    fp_encode(refused, &a.re);
    CHECK_BYTES(bytes, refused, FP_BYTES);
    fp_encode(refused, &a.im);
    CHECK_BYTES(bytes + FP_BYTES, refused, FP_BYTES);
    memset(refused, 0xff, sizeof refused);
    for (size_t part = 0; part < 2; part++) {
        struct fp2 before;

        fp2_encode(bytes, &a);
        memcpy(bytes + part * FP_BYTES, refused, FP_BYTES);
        memset(&other, UNWRITTEN, sizeof other);
        before = other;
        CHECK(!fp2_decode(&other, bytes));
        CHECK(memcmp(&other, &before, sizeof other) == 0);
    }
    // The order goes by the part with i, and by the other part where
    // those are equal.
    fp2_set(&one, 5);
    fp2_set(&two, 3);
    CHECK(fp2_less(&two, &one) && !fp2_less(&one, &two));
    other = (struct fp2){.re = two.re, .im = one.re};
    CHECK(fp2_less(&one, &other) && fp2_less(&two, &other) && !fp2_less(&other, &one));
}

static void run_inv_many(void *argument)
{
    struct fp2 a[FP2_INV_MANY + 1];

    for (size_t i = 0; i < COUNT(a); i++) {
        a[i] = drawn2(8000 + (uint32_t)i);
    }
    fp2_inv_many(a, *(const size_t *)argument);
}

// What the curves need beside the operations of a field: products by i
// and by a number of 64 bits, the conjugate, and several inverses at
// once.
static void test_fp2_more(void)
{
    static const uint64_t numbers[] = {0, 1, 2, 3, 127, 128, 255, UINT64_C(1) << 32, UINT64_MAX};
    struct fp2 zero;
    struct fp2 one;
    struct fp2 i;
    size_t count;

    fp2_set(&zero, 0);
    fp2_set(&one, 1);
    i = (struct fp2){.re = zero.re, .im = one.re};
    for (uint32_t n = 0; n < 40; n++) {
        const struct fp2 x = drawn2(7000 + 8 * n);
        struct fp2 product;
        struct fp2 other;
        struct fp2 a[FP2_INV_MANY + 1];
        struct fp2 before[FP2_INV_MANY + 1];

        // i times the element, and -i times it, also in place.
        fp2_mul(&product, &i, &x);
        fp2_times_i(&other, &x, true);
        CHECK(fp2_equal(&other, &product));
        other = x;
        fp2_times_i(&other, &other, true);
        CHECK(fp2_equal(&other, &product));
        fp2_neg(&product, &product);
        fp2_times_i(&other, &x, false);
        CHECK(fp2_equal(&other, &product));
        other = x;
        fp2_times_i(&other, &other, false);
        CHECK(fp2_equal(&other, &product));

        for (size_t k = 0; k < COUNT(numbers); k++) {
            fp2_set(&other, numbers[k]);
            fp2_mul(&product, &x, &other);
            fp2_scale(&other, &x, numbers[k]);
            CHECK(fp2_equal(&other, &product));
            other = x;
            fp2_scale(&other, &other, numbers[k]);
            CHECK(fp2_equal(&other, &product));
        }
        fp2_add(&product, &x, &x);
        fp2_add(&product, &product, &x);
        fp2_scale(&other, &x, 3);
        CHECK(fp2_equal(&other, &product));

        // The conjugate has the same part without i and minus the other;
        // the element times it is the sum of the squares of the two.
        fp2_conj(&other, &x);
        CHECK(fp_equal(&other.re, &x.re));
        fp_add(&product.re, &other.im, &x.im);
        CHECK(fp_is_zero(&product.re) && !fp_is_zero(&x.im));
        fp2_mul(&product, &x, &other);
        CHECK(fp_is_zero(&product.im));
        fp_sqr(&other.re, &x.re);
        fp_sqr(&other.im, &x.im);
        fp_add(&other.re, &other.re, &other.im);
        CHECK(fp_equal(&product.re, &other.re));
        other = x;
        fp2_conj(&other, &other);
        fp2_conj(&other, &other);
        CHECK(fp2_equal(&other, &x));

        // The inverses of one to four elements are those that each has
        // alone, and what follows them stays as it was.
        for (count = 1; count <= FP2_INV_MANY; count++) {
            for (size_t j = 0; j < COUNT(a); j++) {
                a[j] = drawn2(7000 + 8 * n + 1 + (uint32_t)j);
                before[j] = a[j];
            }
            fp2_inv_many(a, count);
            for (size_t j = 0; j < COUNT(a); j++) {
                fp2_inv(&other, &before[j]);
                CHECK(fp2_equal(&a[j], j < count ? &other : &before[j]));
            }
            // With a zero in any place, all of them come out zero.
            for (size_t nothing = 0; nothing < count; nothing++) {
                memcpy(a, before, sizeof a);
                a[nothing] = zero;
                fp2_inv_many(a, count);
                for (size_t j = 0; j < COUNT(a); j++) {
                    CHECK(j < count ? fp2_is_zero(&a[j]) : fp2_equal(&a[j], &before[j]));
                }
            }
        }
    }
    // To ask for the inverses of none, or of more than there is room
    // for, is a mistake of the caller.
    count = 1;
    CHECK(!check_aborts(run_inv_many, &count));
    count = FP2_INV_MANY;
    CHECK(!check_aborts(run_inv_many, &count));
    count = 0;
    CHECK(check_aborts(run_inv_many, &count));
    count = FP2_INV_MANY + 1;
    CHECK(check_aborts(run_inv_many, &count));
    CHECK(FP2_INV_MANY == 4);
}

static void run_inv(void *argument)
{
    struct fp2 a = *(const struct fp2 *)argument;

    fp2_inv(&a, &a);
    CHECK(!fp2_is_zero(&a));
}

static void run_sqrt(void *argument)
{
    struct fp2 a = *(const struct fp2 *)argument;

    fp2_sqr(&a, &a);
    fp2_sqrt(&a, &a);
    CHECK(fp2_is_square(&a) || !fp2_is_zero(&a));
}

// The stack that the functions take stays below 32 KiB, as that of every
// function of the product does on the processor.
static void test_stack(void)
{
    enum : size_t { MOST = 32 * 1024 };
    struct fp2 a = drawn2(6000);

    CHECK(check_stack(run_inv, &a).len < MOST);
    CHECK(check_stack(run_sqrt, &a).len < MOST);
}

void test_sqisign_field(void)
{
    test_fp_vectors();
    test_fp_numbers();
    test_fp_laws();
    test_fp_limbs();
    test_fp_fenced();
    test_fp2_vectors();
    test_fp2_laws();
    test_fp2_parts();
    test_fp2_more();
    test_stack();
}
