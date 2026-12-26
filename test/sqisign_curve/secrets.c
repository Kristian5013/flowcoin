// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Checks that the sums and the multiples of points give nothing of their
// numbers away by what they do with them: that no jump and no address of
// memory depends on a point, on the curve, or on the number that a point
// is multiplied by. Whoever signs computes with secret points and
// numbers.
//
// The program is run by Valgrind, as mlkem/secrets.c is, which says how
// that works: the secrets are marked as undefined, and Memcheck reports
// where an undefined value decides a jump or serves as an address. The
// program on its own checks nothing.
//
// A ladder looks at the difference of its basis before it starts, which
// is public here as it is to its callers. The points are any numbers of
// the field: what is computed with them does not ask whether they lie on
// the curve.

#include "sqisign/curve/curve.h"

#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>

enum : size_t {
    ELEMENTS = 7,
    POINTS = 6,
    // The bytes that a run leaves: the two numbers of every point.
    LEFT = POINTS * 2 * FP2_BYTES,
    // The bits of the numbers: all that the limbs hold.
    BITS = 64 * CURVE_SCALAR_LIMBS,
};

// Runs the sums and the multiples of curve.h on three points and writes
// what they gave. With `marked` the points, the curve and the number are
// secret.
static void run(uint8_t left[static LEFT], bool marked)
{
    uint8_t bytes[ELEMENTS * FP2_BYTES];
    struct fp2 element[ELEMENTS];
    struct curve curve;
    struct curve_basis basis;
    struct curve_point difference;
    struct curve_point r[POINTS];
    uint64_t n[CURVE_SCALAR_LIMBS];
    uint8_t *at = left;
    bool laddered;

    for (size_t i = 0; i < sizeof bytes; i++) {
        bytes[i] = (uint8_t)(167 * i + 13);
    }
    for (size_t i = 0; i < ELEMENTS; i++) {
        // Numbers below 2^668, which is below p.
        bytes[i * FP2_BYTES + FP_BYTES - 1] &= 0x0f;
        bytes[(i + 1) * FP2_BYTES - 1] &= 0x0f;
        if (!fp2_decode(&element[i], bytes + i * FP2_BYTES)) {
            memset(left, 0, LEFT);
            return;
        }
    }
    if (!curve_set(&curve, &element[0])) {
        memset(left, 0, LEFT);
        return;
    }
    basis.p = (struct curve_point){element[1], element[2]};
    basis.q = (struct curve_point){element[3], element[4]};
    basis.pq = (struct curve_point){element[5], element[6]};
    difference = basis.pq;
    for (size_t i = 0; i < CURVE_SCALAR_LIMBS; i++) {
        n[i] = UINT64_C(0x9e3779b97f4a7c15) * (i + 1);
    }
    if (marked) {
        VALGRIND_MAKE_MEM_UNDEFINED(&curve, sizeof curve);
        VALGRIND_MAKE_MEM_UNDEFINED(&basis.p, sizeof basis.p);
        VALGRIND_MAKE_MEM_UNDEFINED(&basis.q, sizeof basis.q);
        VALGRIND_MAKE_MEM_UNDEFINED(&difference, sizeof difference);
        VALGRIND_MAKE_MEM_UNDEFINED(n, sizeof n);
    }

    curve_double(&r[0], &basis.p, &curve);
    curve_add(&r[1], &basis.p, &basis.q, &difference);
    curve_double_add(&r[2], &r[3], &basis.p, &basis.q, &difference, &curve);
    curve_multiply(&r[4], n, BITS, &basis.p, &curve);
    laddered = curve_ladder(&r[5], n, BITS, &basis, &curve);

    for (size_t i = 0; i < POINTS; i++, at += 2 * FP2_BYTES) {
        fp2_encode(at, &r[i].x);
        fp2_encode(at + FP2_BYTES, &r[i].z);
    }
    // What a run leaves is public from here on.
    VALGRIND_MAKE_MEM_DEFINED(left, LEFT);
    if (!laddered) {
        memset(left, 0, LEFT);
    }
}

int main(void)
{
    static uint8_t plain[LEFT];
    static uint8_t marked[LEFT];
    static const uint8_t nothing[LEFT];

    if (!RUNNING_ON_VALGRIND) {
        printf("run this program under Valgrind\n");
        return 1;
    }
    run(plain, false);
    run(marked, true);
    // The marks change nothing of what is computed, and something was.
    if (memcmp(plain, marked, LEFT) != 0 || memcmp(plain, nothing, LEFT) == 0) {
        printf("the marked run gave other bytes\n");
        return 1;
    }
    return 0;
}
