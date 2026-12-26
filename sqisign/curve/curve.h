// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef SQISIGN_CURVE_CURVE_H
#define SQISIGN_CURVE_CURVE_H

#include "sqisign/field/fp2.h"

#include <stddef.h>
#include <stdint.h>

// The elliptic curves of SQIsign and their points (the specification,
// version 3.0, section 4.4).
//
// A curve is y^2 = x^3 + A x^2 + x over F_p^2, Montgomery's form, and is
// kept as A and as (A + 2) / 4, which doubling a point works with. A
// point is known by its x alone, as the two numbers X : Z of which x is
// the quotient; Z is zero for the point at infinity. A point and its
// negative are then one, and two points are added only where their
// difference is known.
//
// Every curve here has p + 1 points for each of its two forms, and
// 2^664 divides p + 1: the points whose order is a power of two up to
// 2^664 are what the isogenies of SQIsign are made from.
//
// The sums and the multiples of points take the same steps whatever the
// points, the curve and the number are: curve_double(), curve_add(),
// curve_double_add(), curve_multiply(), and curve_ladder() once it has
// looked at the difference of its basis. Everything else takes steps by
// its numbers and is for numbers that are public, as all of a signature
// is to whoever verifies it.
//
// A function that returns false has written nothing.

enum : size_t {
    // The power of two that divides p + 1.
    CURVE_TORSION = 664,
    // The limbs of 64 bits of a number that a point is multiplied by.
    CURVE_SCALAR_LIMBS = 7,
};

struct curve_point {
    struct fp2 x;
    struct fp2 z;
};

struct curve {
    struct fp2 a;
    struct fp2 a24;
};

// Two points P and Q that the points of an order 2^e are the sums of,
// and their difference P - Q.
struct curve_basis {
    struct curve_point p;
    struct curve_point q;
    struct curve_point pq;
};

// The curve with a coefficient A. Returns false for 2 and -2, with which
// the equation is that of no elliptic curve.
[[nodiscard]] bool curve_set(struct curve *curve, const struct fp2 *a);

// 2P; P + Q where P - Q is given; and both at once.
void curve_double(struct curve_point *twice, const struct curve_point *p,
                  const struct curve *curve);
void curve_add(struct curve_point *sum, const struct curve_point *p, const struct curve_point *q,
               const struct curve_point *pq);
void curve_double_add(struct curve_point *twice, struct curve_point *sum,
                      const struct curve_point *p, const struct curve_point *q,
                      const struct curve_point *pq, const struct curve *curve);

// Whether two points are one, and whether a point has order two.
bool curve_equal(const struct curve_point *p, const struct curve_point *q);
bool curve_order_two(const struct curve_point *p, const struct curve *curve);

// [n]P for the number of `bits` bits that the limbs hold, lowest first.
void curve_multiply(struct curve_point *product, const uint64_t *n, size_t bits,
                    const struct curve_point *p, const struct curve *curve);

// P + [n]Q for a basis, by a ladder of `bits` turns. Returns false for a
// basis whose difference has a coordinate of zero, where the turns do
// not compute a sum.
[[nodiscard]] bool curve_ladder(struct curve_point *sum, const uint64_t *n, size_t bits,
                                const struct curve_basis *basis, const struct curve *curve);

// The basis of the points of order 2^order that a hint names on a curve,
// for an order up to CURVE_TORSION: the lowest bit of a hint says whether
// A is a square, and the rest is the number that the x of the first
// point is made with (algorithm 4.95). With a hint that names no such
// basis the points are of another order, which shows where they are
// used.
void curve_basis_from_hint(struct curve_basis *basis, const struct curve *curve, size_t order,
                           uint8_t hint);

// [m]P + [n]Q for a basis and two numbers below 2^bits, of which the
// bits above are not looked at. Returns false where the sum is not
// reached: for two zeros, and where a point on the way has a coordinate
// of zero. Four times a number has to fit the limbs: more bits than
// leave two of them free are a mistake of the caller, which an assertion
// stops.
[[nodiscard]] bool curve_combine(struct curve_point *sum,
                                 const uint64_t m[static CURVE_SCALAR_LIMBS],
                                 const uint64_t n[static CURVE_SCALAR_LIMBS], size_t bits,
                                 const struct curve_basis *basis, const struct curve *curve);

// The curve that an isogeny of degree 2^(length - 2) leads to, whose
// kernel is four times a point of order 2^length. Of the coefficients
// that the curve may be written with it has the largest in the order of
// fp2_less(). Returns false if the point is not of that order, or lies
// over the point (0, 0). A length is even, from four to CURVE_TORSION:
// another is a mistake of the caller, which an assertion stops.
[[nodiscard]] bool curve_isogeny(struct curve *codomain, const struct curve_point *kernel,
                                 const struct curve *curve, size_t length);

// The curve that two numbers a : b stand for which are the X : Z of one
// of its points of order four, written with the largest of the six
// coefficients that such numbers give (algorithm 4.96). Returns false
// where they give none.
[[nodiscard]] bool curve_from_theta(struct curve *curve, const struct fp2 *a,
                                    const struct fp2 *b);

#endif
