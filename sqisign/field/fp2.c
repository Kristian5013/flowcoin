// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "sqisign/field/fp2.h"

#include <assert.h>

bool fp2_decode(struct fp2 *a, const uint8_t bytes[static FP2_BYTES])
{
    struct fp2 read;

    if (!fp_decode(&read.re, bytes) || !fp_decode(&read.im, bytes + FP_BYTES)) {
        return false;
    }
    *a = read;
    return true;
}

void fp2_encode(uint8_t bytes[static FP2_BYTES], const struct fp2 *a)
{
    fp_encode(bytes, &a->re);
    fp_encode(bytes + FP_BYTES, &a->im);
}

void fp2_set(struct fp2 *a, uint64_t value)
{
    fp_set(&a->re, value);
    a->im = (struct fp){0};
}

void fp2_add(struct fp2 *sum, const struct fp2 *a, const struct fp2 *b)
{
    fp_add(&sum->re, &a->re, &b->re);
    fp_add(&sum->im, &a->im, &b->im);
}

void fp2_sub(struct fp2 *difference, const struct fp2 *a, const struct fp2 *b)
{
    fp_sub(&difference->re, &a->re, &b->re);
    fp_sub(&difference->im, &a->im, &b->im);
}

void fp2_neg(struct fp2 *negative, const struct fp2 *a)
{
    fp_neg(&negative->re, &a->re);
    fp_neg(&negative->im, &a->im);
}

void fp2_half(struct fp2 *half, const struct fp2 *a)
{
    fp_half(&half->re, &a->re);
    fp_half(&half->im, &a->im);
}

void fp2_mul(struct fp2 *product, const struct fp2 *a, const struct fp2 *b)
{
    struct fp sum_a;
    struct fp sum_b;
    struct fp re;
    struct fp im;
    struct fp cross;

    // Three products in place of four: the sum of the two that make the
    // part with i is the product of the sums without the other two.
    fp_add(&sum_a, &a->re, &a->im);
    fp_add(&sum_b, &b->re, &b->im);
    fp_mul(&re, &a->re, &b->re);
    fp_mul(&im, &a->im, &b->im);
    fp_mul(&cross, &sum_a, &sum_b);
    fp_sub(&cross, &cross, &re);
    fp_sub(&product->im, &cross, &im);
    fp_sub(&product->re, &re, &im);
}

void fp2_sqr(struct fp2 *square, const struct fp2 *a)
{
    struct fp sum;
    struct fp difference;
    struct fp twice;

    // (x + iy)^2 is (x + y)(x - y) + 2ixy.
    fp_add(&sum, &a->re, &a->im);
    fp_sub(&difference, &a->re, &a->im);
    fp_add(&twice, &a->re, &a->re);
    fp_mul(&square->im, &twice, &a->im);
    fp_mul(&square->re, &sum, &difference);
}

// The norm of an element, x^2 + y^2 for x + iy.
static void fp2_norm(struct fp *norm, const struct fp2 *a)
{
    struct fp square;

    fp_sqr(norm, &a->re);
    fp_sqr(&square, &a->im);
    fp_add(norm, norm, &square);
}

void fp2_inv(struct fp2 *inverse, const struct fp2 *a)
{
    struct fp norm;

    // One over x + iy is x - iy over the norm.
    fp2_norm(&norm, a);
    fp_inv(&norm, &norm);
    fp_mul(&inverse->re, &a->re, &norm);
    fp_mul(&inverse->im, &a->im, &norm);
    fp_neg(&inverse->im, &inverse->im);
}

void fp2_inv_many(struct fp2 *a, size_t count)
{
    struct fp2 before[FP2_INV_MANY];
    struct fp2 inverse;
    struct fp2 one;

    assert(count != 0 && count <= FP2_INV_MANY);
    // before[i] is the product of the elements up to a[i]. The inverse
    // of the last of these, times the product before it, is the inverse
    // of the last element; times that element, the inverse of the
    // product before it; and so on down.
    before[0] = a[0];
    for (size_t i = 1; i < count; i++) {
        fp2_mul(&before[i], &before[i - 1], &a[i]);
    }
    fp2_inv(&inverse, &before[count - 1]);
    for (size_t i = count; i-- > 1;) {
        fp2_mul(&one, &inverse, &before[i - 1]);
        fp2_mul(&inverse, &inverse, &a[i]);
        a[i] = one;
    }
    a[0] = inverse;
}

void fp2_times_i(struct fp2 *product, const struct fp2 *a, bool positive)
{
    struct fp minus_re;
    struct fp minus_im;
    struct fp re;

    // i (x + iy) is -y + ix.
    fp_neg(&minus_re, &a->re);
    fp_neg(&minus_im, &a->im);
    fp_select(&re, &a->im, &minus_im, positive);
    fp_select(&product->im, &minus_re, &a->re, positive);
    product->re = re;
}

void fp2_scale(struct fp2 *product, const struct fp2 *a, uint64_t n)
{
    struct fp number;

    fp_set(&number, n);
    fp_mul(&product->re, &a->re, &number);
    fp_mul(&product->im, &a->im, &number);
}

void fp2_conj(struct fp2 *conjugate, const struct fp2 *a)
{
    conjugate->re = a->re;
    fp_neg(&conjugate->im, &a->im);
}

bool fp2_is_square(const struct fp2 *a)
{
    struct fp norm;

    // An element is a square if its norm is one in F_p.
    fp2_norm(&norm, a);
    return fp_is_square(&norm);
}

void fp2_sqrt(struct fp2 *root, const struct fp2 *a)
{
    struct fp delta;
    struct fp sum;
    struct fp twice;
    struct fp power;
    struct fp check;
    struct fp one;
    struct fp other;
    struct fp negative;
    bool first;

    // Algorithm 4.35, in its order. delta is a root of the norm, or the
    // part without i where there is no other part: the root of the norm
    // could be minus that part, and the sum below zero.
    fp2_norm(&delta, a);
    fp_sqrt(&delta, &delta);
    fp_select(&delta, &delta, &a->re, fp_is_zero(&a->im));
    fp_add(&sum, &delta, &a->re);
    fp_add(&twice, &sum, &sum);
    fp_power(&power, &twice);
    fp_mul(&one, &sum, &power);
    fp_mul(&other, &power, &a->im);
    // If twice the first is a root of `twice`, the root is the two as
    // they are; if not, it is the second and minus the first.
    fp_add(&check, &one, &one);
    fp_sqr(&check, &check);
    first = fp_equal(&check, &twice);
    fp_neg(&negative, &one);
    fp_select(&root->re, &other, &one, first);
    fp_select(&root->im, &negative, &other, first);
}

bool fp2_is_zero(const struct fp2 *a)
{
    return fp_is_zero(&a->re) & fp_is_zero(&a->im);
}

bool fp2_equal(const struct fp2 *a, const struct fp2 *b)
{
    return fp_equal(&a->re, &b->re) & fp_equal(&a->im, &b->im);
}

bool fp2_less(const struct fp2 *a, const struct fp2 *b)
{
    uint8_t one[FP2_BYTES];
    uint8_t other[FP2_BYTES];
    unsigned less = 0;
    unsigned decided = 0;

    // The bytes of an element are its two numbers, lowest byte first and
    // the part with i last: read from their end, the first byte that
    // differs decides.
    fp2_encode(one, a);
    fp2_encode(other, b);
    for (size_t i = FP2_BYTES; i-- > 0;) {
        const unsigned differs = one[i] != other[i];

        less |= (unsigned)(one[i] < other[i]) & ~decided;
        decided |= differs;
    }
    return less != 0;
}

void fp2_select(struct fp2 *chosen, const struct fp2 *a, const struct fp2 *b, bool second)
{
    fp_select(&chosen->re, &a->re, &b->re, second);
    fp_select(&chosen->im, &a->im, &b->im, second);
}

void fp2_swap(struct fp2 *a, struct fp2 *b, bool exchange)
{
    const struct fp2 first = *a;

    fp2_select(a, a, b, exchange);
    fp2_select(b, b, &first, exchange);
}
