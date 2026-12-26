// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef SQISIGN_FIELD_FP_H
#define SQISIGN_FIELD_FP_H

#include "base/cpu.h"

#include <stddef.h>
#include <stdint.h>

// The field of SQIsign: the numbers modulo p = 17 * 2^664 - 1, which is
// the prime of the parameters NIST-V (the specification of SQIsign,
// version 3.0, section 4.2). The field of p^2 elements over it is in
// fp2.h.
//
// A number modulo p is kept in eleven limbs of 64 bits, the lowest first,
// as the number times 2^704 modulo p and below p: Montgomery's form, in
// which a product needs no division. Only what takes a number in or
// gives one out knows of it; to everything else an element is a number
// modulo p.
//
// Every function takes the same steps whatever the numbers are: nothing
// that it does tells a secret among them. A result may be written where
// an operand lies.
//
// A sum, a difference, a product and a square are computed by portable
// code or by code for a kind of processor (fp_x86_64.c), and are the same
// numbers by either.

enum : size_t {
    FP_LIMBS = 11,
    // An element as bytes: the number below p with its lowest byte first.
    FP_BYTES = 84,
};

struct fp {
    uint64_t limb[FP_LIMBS];
};

// The number that the bytes are, if it is below p. Returns false, and
// writes nothing, for bytes that are no number of the field.
[[nodiscard]] bool fp_decode(struct fp *a, const uint8_t bytes[static FP_BYTES]);
void fp_encode(uint8_t bytes[static FP_BYTES], const struct fp *a);

// A number of 64 bits as an element.
void fp_set(struct fp *a, uint64_t value);

void fp_add(struct fp *sum, const struct fp *a, const struct fp *b);
void fp_sub(struct fp *difference, const struct fp *a, const struct fp *b);
void fp_neg(struct fp *negative, const struct fp *a);
void fp_half(struct fp *half, const struct fp *a);
void fp_mul(struct fp *product, const struct fp *a, const struct fp *b);
void fp_sqr(struct fp *square, const struct fp *a);

// a to the power (p - 3) / 4, which the three after it are made of: the
// inverse is a times its fourth power, and zero for zero; a is a square
// if a times its square is one, or a is zero; and a times it is a root of
// a, where a is a square.
void fp_power(struct fp *power, const struct fp *a);
void fp_inv(struct fp *inverse, const struct fp *a);
bool fp_is_square(const struct fp *a);
void fp_sqrt(struct fp *root, const struct fp *a);

bool fp_is_zero(const struct fp *a);
bool fp_equal(const struct fp *a, const struct fp *b);

// `a` if `second` is false, and `b` if it is true.
void fp_select(struct fp *chosen, const struct fp *a, const struct fp *b, bool second);

#if defined(CPU_X86_64)

// The product by the code for the processors of x86-64 that have BMI2 and
// ADX (fp_x86_64.c). fp_mul() and fp_sqr() go to it where cpu_features()
// has CPU_ADX, and nothing else calls it but the tests: on another
// processor it is instructions that the processor does not have.
void fp_mul_x86_64(struct fp *product, const struct fp *a, const struct fp *b);

#endif

#endif
