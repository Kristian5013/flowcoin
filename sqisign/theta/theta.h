// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#ifndef SQISIGN_THETA_THETA_H
#define SQISIGN_THETA_THETA_H

#include "sqisign/curve/curve.h"

#include <stddef.h>

// The isogenies of SQIsign in dimension two (the specification, version
// 3.0, section 4.5): from a product of two elliptic curves to another
// such product, in steps of degree (2, 2) through surfaces that are no
// products. A point of such a surface is four numbers, its theta
// coordinates, and the surface is known by those of its neutral point.
//
// The first step leaves the product, which is called gluing, and has
// formulas of its own; the steps that follow are alike; and the last
// arrives at a product again, from whose neutral point the two curves
// are read. The kernel of the whole is given by two points of the
// product, each a point on either curve, of four times the order of the
// kernel: so no root is taken on the way.
//
// Everything here takes steps by its numbers and is for numbers that are
// public, as all of a signature is to whoever verifies it. Where the
// specification leaves a choice to the code of its authors, that code is
// followed. A function that returns false has written nothing but to
// the memory that it works in.

enum : size_t {
    // The longest chain: the response of a signature is this long.
    THETA_LENGTH = 400,
    // The levels below the top at which the multiples of the kernel are
    // kept on the way down to the first step, and those at which their
    // images are kept after it, for a chain of that length.
    THETA_LADDERS = 6,
    THETA_KEPT = 10,
};

struct theta_point {
    struct fp2 x;
    struct fp2 y;
    struct fp2 z;
    struct fp2 t;
};

// What a surface is known by on the way of a chain: the inverses of the
// coordinates of its neutral point in the dual form, with which a point
// is carried to the surface; the four numbers that the neutral point is
// made of again; and the inverses of its squared coordinates, which
// doubling a point needs and which are computed when a point is doubled
// first.
struct theta_structure {
    struct theta_point inv_dual;
    struct theta_point parts;
    struct theta_point inv_squared;
    bool doubles;
};

// The first step: the matrix that makes theta coordinates of the numbers
// of two points, one on either curve; the neutral point of the surface
// that the step leads to; and the inverses of the images of the two
// points of order eight over the kernel, by which other points are
// carried.
struct theta_gluing {
    struct fp2 matrix[4][4];
    struct theta_point codomain;
    struct theta_point inverses[2];
};

// The memory that a chain works in, which is more than a function here
// keeps on its stack. What it holds between two calls means nothing.
struct theta_work {
    // The x of the four points of the kernel. For each of them, its
    // multiple by a power of two and that multiple less the point: as
    // the ladders stand, and as they stood at each level.
    struct fp2 base[4];
    struct curve_point pairs[4][2];
    struct curve_point ladder[THETA_LADDERS][4][2];
    // The first step, and the surface that the chain has come to.
    struct theta_gluing gluing;
    struct theta_structure structure;
    // The images of the two points of the kernel at each level, and
    // the inverses of the first of them.
    struct theta_point inverses[2];
    struct theta_point kernel[THETA_KEPT][2];
};

// The first of the two curves that a chain of `length` steps leads to
// from the product of two curves, written with the largest of its
// coefficients as curve_isogeny() writes one. The kernel is four times
// two points of order 2^(length + 2): kernel[0] and kernel[1] are the
// first on either curve, kernel[2] and kernel[3] the second. Returns
// false where the points are not of that order, are not the kernel of
// such a chain, or the chain meets a product before its end. A length is
// from two to THETA_LENGTH: another is a mistake of the caller, which an
// assertion stops.
[[nodiscard]] bool theta_chain(struct curve *codomain, struct theta_work *work,
                               const struct curve *first, const struct curve *second,
                               const struct curve_point kernel[static 4], size_t length);

#endif
