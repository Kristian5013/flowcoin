// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef SQISIGN_FIELD_FP2_H
#define SQISIGN_FIELD_FP2_H

#include "sqisign/field/fp.h"

#include <stddef.h>
#include <stdint.h>

// The field of p^2 elements over the numbers modulo p: x + iy with
// i^2 = -1 (the specification of SQIsign, version 3.0, section 4.2). An
// element is its two parts, and every function takes the same steps
// whatever they are. A result may be written where an operand lies.

enum : size_t {
    // An element as bytes: the part without i, and then the part with it.
    FP2_BYTES = 2 * FP_BYTES,
    // The most elements that fp2_inv_many() inverts at a time.
    FP2_INV_MANY = 4,
};

struct fp2 {
    struct fp re;
    struct fp im;
};

// The elements that the bytes are, if both parts are below p. Returns
// false, and writes nothing, for bytes that are no element of the field.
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
