// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Tests of the parts of sqisign.c. Nothing outside that file can call
// them, yet the reading of a matrix has to be tested directly: a
// signature with nothing or with 2^401 for a number of its matrix is
// refused further on whatever this part says of it, since nobody here
// can sign one, and only a call of the part itself shows what it says.
//
// So this file is sqisign.c with tests after it. The function that
// sqisign.c offers is renamed here, to leave the name to the core that
// the other tests call.
#define sqisign_verify sqisign_parts_verify

#include "sqisign/sqisign.c"

#include "test/check.h"
#include "test/sqisign/vectors.h"
#include "test/suites.h"

#include <stdio.h>

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

enum { UNWRITTEN = 0x5c };

// Every matrix of the ten numbers of the answers: nothing, one, numbers
// of one bit in other limbs, the numbers about 2^401 and the greatest.
static void test_matrix(void)
{
    enum : size_t { NUMBERS = 10, MATRICES = NUMBERS * NUMBERS * NUMBERS * NUMBERS };
    uint8_t taken[MATRICES / 8];
    uint8_t bytes[4 * SQISIGN_NUMBER_BYTES];
    uint64_t numbers[4][CURVE_SCALAR_LIMBS];
    uint64_t expected[CURVE_SCALAR_LIMBS];
    size_t count = 0;

    CHECK(COUNT(sqisign_matrix_numbers) == NUMBERS);
    CHECK(unhex(taken, sizeof taken, sqisign_matrices) == sizeof taken);
    for (size_t k = 0; k < MATRICES; k++) {
        const size_t places[4] = {k / (NUMBERS * NUMBERS * NUMBERS),
                                  k / (NUMBERS * NUMBERS) % NUMBERS, k / NUMBERS % NUMBERS,
                                  k % NUMBERS};
        const bool expect = (taken[k / 8] >> k % 8 & 1) != 0;
        const unsigned long failures = check_failures;

        for (size_t place = 0; place < 4; place++) {
            CHECK(unhex(bytes + place * SQISIGN_NUMBER_BYTES, SQISIGN_NUMBER_BYTES,
                        sqisign_matrix_numbers[places[place]]) == SQISIGN_NUMBER_BYTES);
        }
        memset(numbers, UNWRITTEN, sizeof numbers);
        CHECK(sqisign_matrix(numbers, bytes) == expect);
        // The numbers of a matrix that is taken are those of the bytes.
        for (size_t place = 0; expect && place < 4; place++) {
            sqisign_number(expected, bytes + place * SQISIGN_NUMBER_BYTES, SQISIGN_NUMBER_BYTES);
            CHECK(memcmp(numbers[place], expected, sizeof expected) == 0);
        }
        count += expect;
        if (check_failures != failures) {
            printf("  on matrix %zu\n", k);
        }
    }
    CHECK(count == 6256);

    // A number of 2^402 or more in any place, with the lesser matrix
    // beside it: every bit from 402 on alone, and with the bits below.
    for (size_t place = 0; place < 4; place++) {
        for (size_t bit = 8 * SQISIGN_NUMBER_BYTES - 6; bit < 8 * SQISIGN_NUMBER_BYTES; bit++) {
            for (size_t low = 0; low < 2; low++) {
                memset(bytes, 0, sizeof bytes);
                memset(bytes + place * SQISIGN_NUMBER_BYTES, low == 1 ? 0xff : 0,
                       SQISIGN_NUMBER_BYTES - 1);
                bytes[0] |= 1;
                bytes[(place + 1) * SQISIGN_NUMBER_BYTES - 1] = (uint8_t)(1 << bit % 8);
                CHECK(!sqisign_matrix(numbers, bytes));
            }
        }
        // And without that bit the same bytes are a matrix, where the
        // first number is the lesser.
        memset(bytes, 0, sizeof bytes);
        bytes[0] = 1;
        bytes[(place + 1) * SQISIGN_NUMBER_BYTES - 1] = place == 0 ? 0 : 3;
        CHECK(sqisign_matrix(numbers, bytes));
    }
}

// A number is its bytes with the lowest first, in limbs.
static void test_number(void)
{
    uint8_t bytes[SQISIGN_NUMBER_BYTES];
    uint64_t number[CURVE_SCALAR_LIMBS];

    for (size_t i = 0; i < sizeof bytes; i++) {
        bytes[i] = (uint8_t)(i + 1);
    }
    memset(number, UNWRITTEN, sizeof number);
    sqisign_number(number, bytes, sizeof bytes);
    for (size_t i = 0; i < 8 * CURVE_SCALAR_LIMBS; i++) {
        CHECK((uint8_t)(number[i / 8] >> 8 * (i % 8)) == (i < sizeof bytes ? i + 1 : 0));
    }
    memset(number, UNWRITTEN, sizeof number);
    sqisign_number(number, bytes, SQISIGN_CHALLENGE_BYTES);
    for (size_t i = 0; i < 8 * CURVE_SCALAR_LIMBS; i++) {
        CHECK((uint8_t)(number[i / 8] >> 8 * (i % 8)) == (i < SQISIGN_CHALLENGE_BYTES ? i + 1 : 0));
    }
    // The numbers of sqisign.c, written here once more.
    CHECK(SQISIGN_CHALLENGE == 256 && SQISIGN_RESPONSE == 400 && SQISIGN_NUMBER_BYTES == 51);
    CHECK(SQISIGN_AT_MATRIX == 168 && SQISIGN_AT_CHALLENGE == 372 && SQISIGN_AT_HINTS == 404);
}

void test_sqisign_parts(void)
{
    test_matrix();
    test_number();
}
