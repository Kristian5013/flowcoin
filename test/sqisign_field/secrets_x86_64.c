// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Checks that the product of fp_x86_64.c gives nothing of its numbers away
// by what it does with them, as secrets.c checks it of the functions of
// the field: no jump and no address of memory depends on an operand. The
// sum and the difference of that file are functions of the field in a
// build for x86-64, and secrets.c runs them.
//
// The product is called by its name. Valgrind runs the instructions of
// BMI2 and ADX and says of itself that it has no ADX, so under it a
// product of the field goes to the portable code, and a program that
// asked would check nothing. The build adds this one where the processor
// that it is configured on has both.

#include "sqisign/field/fp.h"

#include <stdio.h>
#include <string.h>
#include <valgrind/memcheck.h>

enum : size_t {
    // The numbers that a run leaves: the product of each pair of three
    // operands, an operand with itself among them, and the square of each
    // in its own place.
    LEFT = 9 + 3,
};

#if !defined(CPU_X86_64)
#error "this program is for x86-64"
#endif

// Runs the product on three numbers and leaves what it gave. With `marked`
// the numbers are secret.
static void run(struct fp left[static LEFT], bool marked)
{
    uint8_t bytes[3 * FP_BYTES];
    struct fp a[3];
    size_t at = 0;

    for (size_t i = 0; i < sizeof bytes; i++) {
        bytes[i] = (uint8_t)(167 * i + 13);
    }
    for (size_t i = 0; i < 3; i++) {
        // Below 2^668, which is below p; the last is the greatest number
        // of the field, from which a product comes out as p and more before
        // the prime is taken.
        bytes[(i + 1) * FP_BYTES - 1] &= 0x0f;
        if (!fp_decode(&a[i], bytes + i * FP_BYTES)) {
            printf("the bytes are no number of the field\n");
        }
    }
    memset(&a[2], 0xff, sizeof a[2]);
    a[2].limb[FP_LIMBS - 1] = (UINT64_C(17) << 24) - 1;
    a[2].limb[0] -= 1;
    if (marked) {
        VALGRIND_MAKE_MEM_UNDEFINED(a, sizeof a);
    }
    for (size_t i = 0; i < 3; i++) {
        for (size_t j = 0; j < 3; j++) {
            fp_mul_x86_64(&left[at++], &a[i], &a[j]);
        }
        left[at] = a[i];
        fp_mul_x86_64(&left[at], &left[at], &left[at]);
        at++;
    }
    // What a run leaves is public from here on.
    VALGRIND_MAKE_MEM_DEFINED(left, LEFT * sizeof left[0]);
}

int main(void)
{
    static struct fp plain[LEFT];
    static struct fp marked[LEFT];

    if (!RUNNING_ON_VALGRIND) {
        printf("run this program under Valgrind\n");
        return 1;
    }
    run(plain, false);
    run(marked, true);
    // The marks change nothing of what is computed, and something was.
    if (memcmp(plain, marked, sizeof plain) != 0 ||
        memcmp(&plain[0], &plain[1], sizeof plain[0]) == 0) {
        printf("the marked run gave other numbers\n");
        return 1;
    }
    return 0;
}
