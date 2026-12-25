// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "sqisign/field.h"

#include "base/bytes.h"

#include <assert.h>
#include <string.h>

// The prime is FP_FOLD * 2^640 - 1: ten limbs of all ones under one that
// holds FP_FOLD - 1.
enum : uint64_t {
    FP_FOLD = UINT64_C(17) << 24,
    FP_TOP = FP_FOLD - 1,
};

enum : size_t {
    // The limb that FP_FOLD stands in, and the limbs of a product.
    FP_HIGH = FP_LIMBS - 1,
    FP_WIDE = 2 * FP_LIMBS,
};

// A number of two limbs, for a product of two limbs and what is carried.
typedef unsigned _BitInt(128) fp_wide;

// Limb `i` of the prime.
static uint64_t fp_prime(size_t i)
{
    return i < FP_HIGH ? UINT64_MAX : FP_TOP;
}

// 2^1408 modulo p: a product with it brings a number into Montgomery's
// form.
static const struct fp fp_form = {{
    UINT64_C(0xd3b597795b3d1f00), UINT64_C(0x0f0f0f0f0f0f0ff1), UINT64_C(0x0f0f0f0f0f0f0f0f),
    UINT64_C(0x0f0f0f0f0f0f0f0f), UINT64_C(0x0f0f0f0f0f0f0f0f), UINT64_C(0x0f0f0f0f0f0f0f0f),
    UINT64_C(0x0f0f0f0f0f0f0f0f), UINT64_C(0x0f0f0f0f0f0f0f0f), UINT64_C(0x0f0f0f0f0f0f0f0f),
    UINT64_C(0x0f0f0f0f0f0f0f0f), UINT64_C(0x000000000f0f0f0f),
}};

// All ones if the condition holds, and zero if it does not.
static uint64_t fp_mask(bool condition)
{
    return 0 - (uint64_t)condition;
}

// Takes the prime from limbs that hold a number below twice the prime,
// if they hold the prime or more. Returns whether they did.
static bool fp_below(struct fp *a)
{
    struct fp less;
    uint64_t borrow = 0;

    for (size_t i = 0; i < FP_LIMBS; i++) {
        const fp_wide difference = (fp_wide)a->limb[i] - fp_prime(i) - borrow;

        less.limb[i] = (uint64_t)difference;
        borrow = (uint64_t)(difference >> 64) & 1;
    }
    // A borrow out of the highest limb says that the number was below p,
    // and stays.
    for (size_t i = 0; i < FP_LIMBS; i++) {
        a->limb[i] ^= (a->limb[i] ^ less.limb[i]) & fp_mask(borrow == 0);
    }
    return borrow == 0;
}

void fp_add(struct fp *sum, const struct fp *a, const struct fp *b)
{
    uint64_t carry = 0;

    // Two numbers below p have room in the limbs: p is 669 bits of 704.
    for (size_t i = 0; i < FP_LIMBS; i++) {
        const fp_wide total = (fp_wide)a->limb[i] + b->limb[i] + carry;

        sum->limb[i] = (uint64_t)total;
        carry = (uint64_t)(total >> 64);
    }
    (void)fp_below(sum);
}

void fp_sub(struct fp *difference, const struct fp *a, const struct fp *b)
{
    uint64_t borrow = 0;
    uint64_t carry = 0;

    for (size_t i = 0; i < FP_LIMBS; i++) {
        const fp_wide left = (fp_wide)a->limb[i] - b->limb[i] - borrow;

        difference->limb[i] = (uint64_t)left;
        borrow = (uint64_t)(left >> 64) & 1;
    }
    // What went below zero comes back by the prime.
    for (size_t i = 0; i < FP_LIMBS; i++) {
        const fp_wide total =
            (fp_wide)difference->limb[i] + (fp_prime(i) & fp_mask(borrow != 0)) + carry;

        difference->limb[i] = (uint64_t)total;
        carry = (uint64_t)(total >> 64);
    }
}

void fp_neg(struct fp *negative, const struct fp *a)
{
    const struct fp zero = {0};

    fp_sub(negative, &zero, a);
}

void fp_half(struct fp *half, const struct fp *a)
{
    const uint64_t odd = fp_mask((a->limb[0] & 1) != 0);

    // Half of an odd number is half of the even number below it and half
    // of the prime and one, which is FP_FOLD / 2 in the highest limb.
    for (size_t i = 0; i < FP_HIGH; i++) {
        half->limb[i] = (a->limb[i] >> 1) + (a->limb[i + 1] << 63);
    }
    half->limb[FP_HIGH] = (a->limb[FP_HIGH] >> 1) + (FP_FOLD / 2 & odd);
}

// Divides a number of twice the limbs by 2^704 modulo p, which is how a
// product in Montgomery's form comes back into it. The number is below
// p * 2^704.
//
// Limb after limb from the lowest, a multiple of the prime is added that
// brings the limb to zero. The prime ends in a limb of all ones, so the
// multiple is the limb itself: the limb goes, and FP_FOLD times the limb
// comes in ten limbs higher.
static void fp_reduce(struct fp *quotient, uint64_t wide[static FP_WIDE])
{
    uint64_t carry = 0;

    for (size_t i = 0; i < FP_LIMBS; i++) {
        const fp_wide folded = (fp_wide)wide[i] * FP_FOLD;
        fp_wide total = (fp_wide)wide[i + FP_HIGH] + (uint64_t)folded;

        wide[i + FP_HIGH] = (uint64_t)total;
        total = (fp_wide)wide[i + FP_LIMBS] + (uint64_t)(folded >> 64) +
                (uint64_t)(total >> 64) + carry;
        wide[i + FP_LIMBS] = (uint64_t)total;
        // What goes over is of the next limb, which the next turn adds to.
        carry = (uint64_t)(total >> 64);
    }
    memcpy(quotient->limb, wide + FP_LIMBS, sizeof quotient->limb);
    (void)fp_below(quotient);
}

void fp_mul(struct fp *product, const struct fp *a, const struct fp *b)
{
    uint64_t wide[FP_WIDE] = {0};

    for (size_t i = 0; i < FP_LIMBS; i++) {
        uint64_t carry = 0;

        for (size_t j = 0; j < FP_LIMBS; j++) {
            const fp_wide total =
                (fp_wide)a->limb[i] * b->limb[j] + wide[i + j] + carry;

            wide[i + j] = (uint64_t)total;
            carry = (uint64_t)(total >> 64);
        }
        wide[i + FP_LIMBS] = carry;
    }
    fp_reduce(product, wide);
}

void fp_sqr(struct fp *square, const struct fp *a)
{
    uint64_t wide[FP_WIDE] = {0};
    uint64_t over = 0;
    uint64_t carry = 0;

    // The products of two different limbs, each once: of every limb but
    // the last with the limbs above it.
    for (size_t i = 0; i < FP_HIGH; i++) {
        uint64_t above = 0;

        for (size_t j = i + 1; j < FP_LIMBS; j++) {
            const fp_wide total =
                (fp_wide)a->limb[i] * a->limb[j] + wide[i + j] + above;

            wide[i + j] = (uint64_t)total;
            above = (uint64_t)(total >> 64);
        }
        wide[i + FP_LIMBS] = above;
    }
    // Twice that, and the square of each limb.
    for (size_t i = 0; i < FP_WIDE; i++) {
        const uint64_t limb = wide[i];

        wide[i] = (limb << 1) + over;
        over = limb >> 63;
    }
    for (size_t i = 0; i < FP_LIMBS; i++) {
        fp_wide total = (fp_wide)a->limb[i] * a->limb[i] + wide[2 * i] + carry;

        wide[2 * i] = (uint64_t)total;
        total = (fp_wide)wide[2 * i + 1] + (uint64_t)(total >> 64);
        wide[2 * i + 1] = (uint64_t)total;
        carry = (uint64_t)(total >> 64);
    }
    fp_reduce(square, wide);
}

bool fp_decode(struct fp *a, const uint8_t bytes[static FP_BYTES])
{
    struct fp read;
    struct fp checked;

    for (size_t i = 0; i < FP_HIGH; i++) {
        read.limb[i] = load64_le(bytes + 8 * i);
    }
    read.limb[FP_HIGH] = load32_le(bytes + 8 * FP_HIGH);
    // A number that the prime can be taken from is none of the field.
    checked = read;
    if (fp_below(&checked)) {
        return false;
    }
    fp_mul(a, &read, &fp_form);
    return true;
}

void fp_encode(uint8_t bytes[static FP_BYTES], const struct fp *a)
{
    uint64_t wide[FP_WIDE];
    struct fp number;

    // Out of Montgomery's form: divided by 2^704.
    memcpy(wide, a->limb, sizeof a->limb);
    memset(wide + FP_LIMBS, 0, sizeof a->limb);
    fp_reduce(&number, wide);
    for (size_t i = 0; i < FP_HIGH; i++) {
        store64_le(bytes + 8 * i, number.limb[i]);
    }
    store32_le(bytes + 8 * FP_HIGH, (uint32_t)number.limb[FP_HIGH]);
}

void fp_set(struct fp *a, uint64_t value)
{
    const struct fp number = {{value}};

    fp_mul(a, &number, &fp_form);
}

// Squares a number in place so many times.
static void fp_sqr_many(struct fp *a, size_t times)
{
    for (size_t i = 0; i < times; i++) {
        fp_sqr(a, a);
    }
}

void fp_power(struct fp *power, const struct fp *a)
{
    // ones[k] is a to the power 2^(2^k) - 1, an exponent of 2^k ones: that
    // of twice as many ones is that of half of them, squared as many
    // times as it has ones, times itself.
    struct fp ones[10];
    struct fp run;
    struct fp high;

    ones[0] = *a;
    for (size_t k = 1; k < 10; k++) {
        run = ones[k - 1];
        fp_sqr_many(&run, (size_t)1 << (k - 1));
        fp_mul(&ones[k], &run, &ones[k - 1]);
    }
    // 662 ones are runs of 512, 128, 16, 4 and 2 of them.
    run = ones[9];
    fp_sqr_many(&run, 128);
    fp_mul(&run, &run, &ones[7]);
    fp_sqr_many(&run, 16);
    fp_mul(&run, &run, &ones[4]);
    fp_sqr_many(&run, 4);
    fp_mul(&run, &run, &ones[2]);
    fp_sqr_many(&run, 2);
    fp_mul(&run, &run, &ones[1]);
    // (p - 3) / 4 is 17 * 2^662 - 1: sixteen times 2^662, and 662 ones.
    fp_mul(&high, &run, a);
    fp_sqr_many(&high, 4);
    fp_mul(power, &high, &run);
}

void fp_inv(struct fp *inverse, const struct fp *a)
{
    struct fp power;

    // 4 * (p - 3) / 4 + 1 is p - 2.
    fp_power(&power, a);
    fp_sqr_many(&power, 2);
    fp_mul(inverse, &power, a);
}

bool fp_is_square(const struct fp *a)
{
    struct fp power;
    struct fp square;

    // 2 * (p - 3) / 4 + 1 is (p - 1) / 2: the power is one for a square,
    // zero for zero and minus one for the rest, and of these three the
    // first two are their own squares.
    fp_power(&power, a);
    fp_sqr(&power, &power);
    fp_mul(&power, &power, a);
    fp_sqr(&square, &power);
    return fp_equal(&square, &power);
}

void fp_sqrt(struct fp *root, const struct fp *a)
{
    struct fp power;

    // (p - 3) / 4 + 1 is (p + 1) / 4.
    fp_power(&power, a);
    fp_mul(root, &power, a);
}

bool fp_is_zero(const struct fp *a)
{
    uint64_t any = 0;

    for (size_t i = 0; i < FP_LIMBS; i++) {
        any |= a->limb[i];
    }
    return any == 0;
}

bool fp_equal(const struct fp *a, const struct fp *b)
{
    uint64_t any = 0;

    for (size_t i = 0; i < FP_LIMBS; i++) {
        any |= a->limb[i] ^ b->limb[i];
    }
    return any == 0;
}

void fp_select(struct fp *chosen, const struct fp *a, const struct fp *b, bool second)
{
    for (size_t i = 0; i < FP_LIMBS; i++) {
        chosen->limb[i] = a->limb[i] ^ ((a->limb[i] ^ b->limb[i]) & fp_mask(second));
    }
}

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
