// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "sqisign/field/fp.h"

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

// The sum, the difference, the product and the square in portable C: what
// every other code for them has to return.
//
// In a build for x86-64 the sum and the difference are assembly, and only
// the tests call these two, to compare it with them.

[[maybe_unused]] static void fp_add_portable(struct fp *sum, const struct fp *a,
                                             const struct fp *b)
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

[[maybe_unused]] static void fp_sub_portable(struct fp *difference, const struct fp *a,
                                             const struct fp *b)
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

// The product and the square are kept out of the functions that choose
// between them and the code for a processor: with this code inside them
// those would save registers for it before they know whether it runs.
[[gnu::noinline]] static void fp_mul_portable(struct fp *product, const struct fp *a,
                                              const struct fp *b)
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

[[gnu::noinline]] static void fp_sqr_portable(struct fp *square, const struct fp *a)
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

// The four by the code for the processor that this is. For x86-64 the sum
// and the difference are in fp_x86_64.c.

#if !defined(CPU_X86_64)

void fp_add(struct fp *sum, const struct fp *a, const struct fp *b)
{
    fp_add_portable(sum, a, b);
}

void fp_sub(struct fp *difference, const struct fp *a, const struct fp *b)
{
    fp_sub_portable(difference, a, b);
}

#endif

void fp_mul(struct fp *product, const struct fp *a, const struct fp *b)
{
#if defined(CPU_X86_64)
    if (cpu_features() & CPU_ADX) {
        fp_mul_x86_64(product, a, b);
        return;
    }
#endif
    fp_mul_portable(product, a, b);
}

void fp_sqr(struct fp *square, const struct fp *a)
{
#if defined(CPU_X86_64)
    if (cpu_features() & CPU_ADX) {
        fp_mul_x86_64(square, a, a);
        return;
    }
#endif
    fp_sqr_portable(square, a);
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
