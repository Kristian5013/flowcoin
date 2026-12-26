// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef SQISIGN_FIELD_H
#define SQISIGN_FIELD_H

#include <stddef.h>
#include <stdint.h>

// The fields of SQIsign: the numbers modulo p = 17 * 2^664 - 1, which is
// the prime of the parameters NIST-V, and the field of p^2 elements over
// them, x + iy with i^2 = -1 (the specification of SQIsign, version 3.0,
// section 4.2).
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

enum : size_t {
    FP_LIMBS = 11,
    // An element as bytes: of F_p the number below p with its lowest byte
    // first, of F_p^2 the part without i and then the part with it.
    FP_BYTES = 84,
    FP2_BYTES = 2 * FP_BYTES,
};

struct fp {
    uint64_t limb[FP_LIMBS];
};

struct fp2 {
    struct fp re;
    struct fp im;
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

// The same for F_p^2. Bytes are no element if either part is none.
[[nodiscard]] bool fp2_decode(struct fp2 *a, const uint8_t bytes[static FP2_BYTES]);
void fp2_encode(uint8_t bytes[static FP2_BYTES], const struct fp2 *a);
void fp2_set(struct fp2 *a, uint64_t value);

void fp2_add(struct fp2 *sum, const struct fp2 *a, const struct fp2 *b);
void fp2_sub(struct fp2 *difference, const struct fp2 *a, const struct fp2 *b);
void fp2_neg(struct fp2 *negative, const struct fp2 *a);
void fp2_half(struct fp2 *half, const struct fp2 *a);
void fp2_mul(struct fp2 *product, const struct fp2 *a, const struct fp2 *b);
void fp2_sqr(struct fp2 *square, const struct fp2 *a);

// i times an element, or -i times it; an element times a number of 64
// bits; and x - iy for x + iy.
void fp2_times_i(struct fp2 *product, const struct fp2 *a, bool positive);
void fp2_scale(struct fp2 *product, const struct fp2 *a, uint64_t n);
void fp2_conj(struct fp2 *conjugate, const struct fp2 *a);

// The inverse, and zero for zero.
void fp2_inv(struct fp2 *inverse, const struct fp2 *a);

// The inverses of up to FP2_INV_MANY elements, in place, for one
// inversion and three products an element. With a zero among them, all
// come out zero. To ask for the inverses of none, or of more, is a
// mistake of the caller, which an assertion stops.
enum : size_t { FP2_INV_MANY = 4 };
void fp2_inv_many(struct fp2 *a, size_t count);

// Whether a is a square, which zero is, and a root of a square: the one
// that algorithm 4.35 of the specification gives, which those who derive
// a point from it have to agree on.
bool fp2_is_square(const struct fp2 *a);
void fp2_sqrt(struct fp2 *root, const struct fp2 *a);

bool fp2_is_zero(const struct fp2 *a);
bool fp2_equal(const struct fp2 *a, const struct fp2 *b);

// The order of definition 4.2.1: by the parts with i as numbers below p,
// and by the other parts where those are equal.
bool fp2_less(const struct fp2 *a, const struct fp2 *b);

void fp2_select(struct fp2 *chosen, const struct fp2 *a, const struct fp2 *b, bool second);

// Exchanges two elements if `exchange` is true.
void fp2_swap(struct fp2 *a, struct fp2 *b, bool exchange);

#endif
