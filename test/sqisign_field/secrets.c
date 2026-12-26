// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Checks that the arithmetic of SQIsign's fields gives nothing of its
// numbers away by what it does with them: that no jump and no address of
// memory depends on an element, nor on the condition by which one of two
// is chosen. Whoever signs computes with secret elements.
//
// The program is run by Valgrind, as mlkem/secrets.c is, which says how
// that works: the secrets are marked as undefined, and Memcheck reports
// where an undefined value decides a jump or serves as an address. The
// program on its own checks nothing.
//
// Bytes are read as elements before they are marked: whether bytes are a
// number of the field is asked of what comes from outside, and is
// public.

#include "sqisign/field/fp2.h"

#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>

enum : size_t {
    // The bytes that a run leaves: nine elements of F_p, eighteen of
    // F_p^2 and nine answers.
    LEFT = 9 * FP_BYTES + 18 * FP2_BYTES + 9,
};

// Runs every function of fp.h and fp2.h on three elements and writes what they
// gave. With `marked` the elements and the conditions are secret.
static void run(uint8_t left[static LEFT], bool marked)
{
    uint8_t bytes[3 * FP2_BYTES];
    struct fp2 a[3];
    struct fp r[9];
    struct fp2 r2[18];
    bool answers[9];
    bool condition[2] = {false, true};
    uint8_t *at = left;

    for (size_t i = 0; i < sizeof bytes; i++) {
        bytes[i] = (uint8_t)(167 * i + 13);
    }
    for (size_t i = 0; i < 3; i++) {
        // Numbers below 2^668, which is below p. The second element has
        // no part with i, which a root looks at.
        bytes[i * FP2_BYTES + FP_BYTES - 1] &= 0x0f;
        bytes[(i + 1) * FP2_BYTES - 1] &= 0x0f;
        if (i == 1) {
            memset(bytes + i * FP2_BYTES + FP_BYTES, 0, FP_BYTES);
        }
        if (!fp2_decode(&a[i], bytes + i * FP2_BYTES)) {
            memset(left, 0, LEFT);
            return;
        }
    }
    if (marked) {
        VALGRIND_MAKE_MEM_UNDEFINED(a, sizeof a);
        VALGRIND_MAKE_MEM_UNDEFINED(condition, sizeof condition);
    }

    fp_add(&r[0], &a[0].re, &a[0].im);
    fp_sub(&r[1], &a[0].re, &a[0].im);
    fp_neg(&r[2], &a[0].re);
    fp_half(&r[3], &a[0].im);
    fp_mul(&r[4], &a[0].re, &a[2].im);
    fp_sqr(&r[5], &a[2].re);
    fp_inv(&r[6], &a[0].re);
    fp_sqrt(&r[7], &r[5]);
    fp_select(&r[8], &a[0].re, &a[0].im, condition[1]);
    answers[0] = fp_is_square(&a[0].re);
    answers[1] = fp_is_zero(&a[0].re);
    answers[2] = fp_equal(&a[0].re, &a[0].im);

    fp2_add(&r2[0], &a[0], &a[2]);
    fp2_sub(&r2[1], &a[0], &a[2]);
    fp2_neg(&r2[2], &a[0]);
    fp2_half(&r2[3], &a[2]);
    fp2_mul(&r2[4], &a[0], &a[2]);
    fp2_sqr(&r2[5], &a[0]);
    fp2_inv(&r2[6], &a[2]);
    fp2_sqrt(&r2[7], &r2[5]);
    fp2_sqrt(&r2[8], &a[1]);
    fp2_select(&r2[9], &a[0], &a[2], condition[0]);
    r2[10] = a[2];
    fp2_swap(&r2[9], &r2[10], condition[1]);
    fp2_times_i(&r2[11], &a[0], condition[0]);
    fp2_times_i(&r2[12], &a[0], condition[1]);
    fp2_scale(&r2[13], &a[2], 127);
    fp2_conj(&r2[14], &a[0]);
    r2[15] = a[0];
    r2[16] = a[2];
    r2[17] = r2[5];
    fp2_inv_many(&r2[15], 3);
    answers[3] = fp2_is_square(&a[0]);
    answers[4] = fp2_is_square(&r2[5]);
    answers[5] = fp2_is_zero(&a[1]);
    answers[6] = fp2_equal(&a[0], &a[2]);
    answers[7] = fp2_less(&a[0], &a[2]);
    answers[8] = fp2_less(&a[2], &a[0]);

    for (size_t i = 0; i < 9; i++, at += FP_BYTES) {
        fp_encode(at, &r[i]);
    }
    for (size_t i = 0; i < 18; i++, at += FP2_BYTES) {
        fp2_encode(at, &r2[i]);
    }
    memcpy(at, answers, sizeof answers);
    // What a run leaves is public from here on.
    VALGRIND_MAKE_MEM_DEFINED(left, LEFT);
}

int main(void)
{
    static uint8_t plain[LEFT];
    static uint8_t marked[LEFT];

    if (!RUNNING_ON_VALGRIND) {
        printf("run this program under Valgrind\n");
        return 1;
    }
    run(plain, false);
    run(marked, true);
    // The marks change nothing of what is computed, and something was.
    if (memcmp(plain, marked, LEFT) != 0 || plain[0] == plain[1]) {
        printf("the marked run gave other bytes\n");
        return 1;
    }
    return 0;
}
