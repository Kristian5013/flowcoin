// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "sqisign/sqisign.h"

#include "test/check.h"
#include "test/sqisign/vectors.h"
#include "test/suites.h"

#include <stdio.h>
#include <string.h>

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

enum : size_t {
    // The longest message of the answers.
    MESSAGE_MOST = 33 * 32 + 1,
};

enum { UNWRITTEN = 0x5c };

// The memory that the verifications of the tests work in.
static struct sqisign_work work;

// Verifies a vector as it is. The bytes lie in memory that ends where
// the process may not read, each at its end: a verification reads none
// beyond them.
static bool verifies(const struct sqisign_vector *vector)
{
    const size_t len = strlen(vector->message) / 2;
    struct check_piece key = check_piece(SQISIGN_PUBLIC_BYTES, false);
    struct check_piece signature = check_piece(SQISIGN_SIGNATURE_BYTES, false);
    struct check_piece message = check_piece(len, false);
    bool valid;

    CHECK(unhex(key.at, SQISIGN_PUBLIC_BYTES, vector->key) == SQISIGN_PUBLIC_BYTES);
    CHECK(unhex(signature.at, SQISIGN_SIGNATURE_BYTES, vector->signature) ==
          SQISIGN_SIGNATURE_BYTES);
    CHECK(len <= MESSAGE_MOST);
    CHECK(unhex(message.at, len, vector->message) == len);
    // What the memory holds before a verification means nothing to it.
    memset(&work, UNWRITTEN, sizeof work);
    valid = sqisign_verify(&work, key.at, message.at, len, signature.at);
    check_piece_free(&key);
    check_piece_free(&signature);
    check_piece_free(&message);
    return valid;
}

// The records of the submission, and keys, signatures and messages that
// are changed, with what the model says of each.
static void test_vectors(void)
{
    size_t valid = 0;

    for (size_t v = 0; v < COUNT(sqisign_vectors); v++) {
        const struct sqisign_vector *vector = &sqisign_vectors[v];
        const unsigned long failures = check_failures;

        CHECK(verifies(vector) == vector->valid);
        valid += vector->valid;
        if (check_failures != failures) {
            printf("  on %zu, %s\n", v, vector->what);
        }
    }
    // The 32 records, and three signatures of the first with half the
    // order of a point more in a number of the matrix.
    CHECK(valid == 35 && COUNT(sqisign_vectors) == 101);
    CHECK(SQISIGN_PUBLIC_BYTES == 169 && SQISIGN_SIGNATURE_BYTES == 406);
}

// A message of no bytes is a message, wherever it is said to lie.
static void test_empty(void)
{
    const struct sqisign_vector *vector = &sqisign_vectors[0];
    uint8_t key[SQISIGN_PUBLIC_BYTES];
    uint8_t signature[SQISIGN_SIGNATURE_BYTES];
    uint8_t message[MESSAGE_MOST];

    CHECK(unhex(key, sizeof key, vector->key) == sizeof key);
    CHECK(unhex(signature, sizeof signature, vector->signature) == sizeof signature);
    CHECK(unhex(message, sizeof message, vector->message) == 33);
    CHECK(sqisign_verify(&work, key, message, 33, signature));
    CHECK(!sqisign_verify(&work, key, message, 0, signature));
    CHECK(!sqisign_verify(&work, key, nullptr, 0, signature));
}

static void run_verify(void *argument)
{
    CHECK(verifies(&sqisign_vectors[*(const size_t *)argument]));
}

// The stack that a verification takes stays below 32 KiB, as that of
// every function of the product does on the processor: what is more than
// that lies in the memory that its caller gives it.
static void test_stack(void)
{
    enum : size_t { MOST = 32 * 1024 };
    size_t v = 0;

    CHECK(check_stack(run_verify, &v).len < MOST);
}

void test_sqisign(void)
{
    test_vectors();
    test_empty();
    test_stack();
}
