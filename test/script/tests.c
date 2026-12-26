// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "chain/script.h"

#include "crypto/keccak.h"
#include "test/check.h"
#include "test/script/vectors.h"
#include "test/suites.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

enum : size_t {
    // The keys of a table lie this far apart in one run of every case and
    // side by side in another: a program finds them either way.
    WIDE = 211,
    // The bytes that hold a bit for each key of the tests, and how many
    // follow them that hold UNWRITTEN before a call. One that no longer
    // does was written by mistake.
    WANTED = (SCRIPT_TEST_KEYS + 7) / 8,
    GUARD = 16,
    // The longest program and the most bytes of items of a case.
    PROGRAM = SCRIPT_PROGRAM_MAX + 1,
    GIVEN = SCRIPT_GIVEN_MAX + SCRIPT_ITEM_MAX + 2,
};

enum { UNWRITTEN = 0x5c };

static uint8_t keys[SCRIPT_TEST_KEYS * SCRIPT_KEY_BYTES];
static uint8_t keys_wide[SCRIPT_TEST_KEYS * WIDE];
// The digests of the keys, as the model has them.
static uint8_t named[SCRIPT_TEST_KEYS * SCRIPT_DIGEST_BYTES];

// A program and its items as a case has them, each in memory of its own
// that ends where the process may not read: a run that reads past the end
// of either ends the tests.
struct placed {
    struct check_piece program;
    struct check_piece given;
    size_t program_len;
    size_t given_len;
};

static struct placed place(const uint8_t *program, size_t program_len, const uint8_t *given,
                           size_t given_len)
{
    struct placed placed = {
        .program = check_piece(program_len, false),
        .given = check_piece(given_len, false),
        .program_len = program_len,
        .given_len = given_len,
    };

    if (program_len != 0) {
        memcpy(placed.program.at, program, program_len);
    }
    if (given_len != 0) {
        memcpy(placed.given.at, given, given_len);
    }
    return placed;
}

static void unplace(struct placed *placed)
{
    check_piece_free(&placed->program);
    check_piece_free(&placed->given);
}

// Runs what was placed for a transaction of a height, an input of an age
// and the first `signers` keys of the tests, which lie `stride` apart.
// Returns whether it spends, and writes the keys that it asked for, a bit
// for each. Checks that no bit was set beyond those of the keys that
// signed, and no byte written beyond these bits.
static bool runs(const struct placed *placed, uint32_t height, uint32_t age, size_t signers,
                 size_t stride, uint32_t *wanted)
{
    uint8_t bits[WANTED + GUARD];
    const size_t bytes = (signers + 7) / 8;
    const struct script_asked asked = {
        .height = height,
        .age = age,
        .keys = stride == WIDE ? keys_wide : keys,
        .stride = stride,
        .signers = signers,
        .wanted = signers == 0 ? nullptr : bits,
    };

    memset(bits, 0, bytes);
    memset(bits + bytes, UNWRITTEN, sizeof bits - bytes);
    const bool spends = script_run(placed->program.at, placed->program_len, placed->given.at,
                                   placed->given_len, &asked);

    CHECK(all_bytes(bits + bytes, sizeof bits - bytes, UNWRITTEN));
    *wanted = 0;
    for (size_t i = 0; i < bytes; i++) {
        *wanted |= (uint32_t)bits[i] << (8 * i);
    }
    CHECK(*wanted >> signers == 0);
    return spends;
}

static void check_vector(const struct script_vector *vector)
{
    static uint8_t program[PROGRAM];
    static uint8_t given[GIVEN];
    const unsigned long failures = check_failures;
    const size_t program_len = unhex(program, sizeof program, vector->program);
    const size_t given_len = unhex(given, sizeof given, vector->given);
    struct placed placed = place(program, program_len, given, given_len);
    uint32_t wanted;

    CHECK(runs(&placed, vector->height, vector->age, vector->signers, SCRIPT_KEY_BYTES,
               &wanted) == vector->spends);
    // What a program asked for is the caller's to know where it spends.
    CHECK(!vector->spends || wanted == vector->wanted);
    CHECK(runs(&placed, vector->height, vector->age, vector->signers, WIDE, &wanted) ==
          vector->spends);
    CHECK(!vector->spends || wanted == vector->wanted);
    unplace(&placed);
    if (check_failures != failures) {
        printf("  in the case \"%s\"\n", vector->name);
    }
}

static void test_vectors(void)
{
    for (size_t v = 0; v < COUNT(script_vectors); v++) {
        check_vector(&script_vectors[v]);
    }
    for (size_t v = 0; v < COUNT(script_drawn); v++) {
        check_vector(&script_drawn[v]);
    }
}

// Writes a program of `len` bytes that spends if it is not too long: it
// puts an item on the stack and takes it off again for as long as it is,
// and ends with a truth.
static void padded(uint8_t *program, size_t len)
{
    size_t at = 0;

    // The truth takes a byte, and what comes before it is made of pieces
    // of three bytes, with pieces of two in front until that fits.
    assert(len >= 5);
    while ((len - 1 - at) % 3 != 0) {
        program[at++] = SCRIPT_0;
        program[at++] = SCRIPT_DROP;
    }
    while (at < len - 1) {
        program[at++] = 1;
        program[at++] = 0x77;
        program[at++] = SCRIPT_DROP;
    }
    program[at++] = SCRIPT_1;
    assert(at == len);
}

// The longest program spends, and one that is a byte longer and would
// spend as well does not.
static void test_longest(void)
{
    static uint8_t program[SCRIPT_PROGRAM_MAX + 1];
    uint32_t wanted;

    for (size_t len = SCRIPT_PROGRAM_MAX; len <= SCRIPT_PROGRAM_MAX + 1; len++) {
        struct placed placed;

        padded(program, len);
        placed = place(program, len, nullptr, 0);
        CHECK(runs(&placed, 0, 0, 0, SCRIPT_KEY_BYTES, &wanted) == (len == SCRIPT_PROGRAM_MAX));
        unplace(&placed);
    }
}

// The numbers of the operations are those that Bitcoin's Script has for
// them, written here once more, and that of SHAKE256, which Bitcoin does
// not have.
static void test_numbers(void)
{
    static const struct {
        uint8_t operation;
        uint8_t number;
    } numbers[] = {
        {SCRIPT_0, 0x00},
        {SCRIPT_PUSHDATA1, 0x4c},
        {SCRIPT_1NEGATE, 0x4f},
        {SCRIPT_1, 0x51},
        {SCRIPT_16, 0x60},
        {SCRIPT_NOP, 0x61},
        {SCRIPT_IF, 0x63},
        {SCRIPT_NOTIF, 0x64},
        {SCRIPT_ELSE, 0x67},
        {SCRIPT_ENDIF, 0x68},
        {SCRIPT_VERIFY, 0x69},
        {SCRIPT_RETURN, 0x6a},
        {SCRIPT_TOALTSTACK, 0x6b},
        {SCRIPT_FROMALTSTACK, 0x6c},
        {SCRIPT_2DROP, 0x6d},
        {SCRIPT_2DUP, 0x6e},
        {SCRIPT_3DUP, 0x6f},
        {SCRIPT_2OVER, 0x70},
        {SCRIPT_2ROT, 0x71},
        {SCRIPT_2SWAP, 0x72},
        {SCRIPT_IFDUP, 0x73},
        {SCRIPT_DEPTH, 0x74},
        {SCRIPT_DROP, 0x75},
        {SCRIPT_DUP, 0x76},
        {SCRIPT_NIP, 0x77},
        {SCRIPT_OVER, 0x78},
        {SCRIPT_PICK, 0x79},
        {SCRIPT_ROLL, 0x7a},
        {SCRIPT_ROT, 0x7b},
        {SCRIPT_SWAP, 0x7c},
        {SCRIPT_TUCK, 0x7d},
        {SCRIPT_CAT, 0x7e},
        {SCRIPT_SIZE, 0x82},
        {SCRIPT_EQUAL, 0x87},
        {SCRIPT_EQUALVERIFY, 0x88},
        {SCRIPT_1ADD, 0x8b},
        {SCRIPT_1SUB, 0x8c},
        {SCRIPT_NEGATE, 0x8f},
        {SCRIPT_ABS, 0x90},
        {SCRIPT_NOT, 0x91},
        {SCRIPT_0NOTEQUAL, 0x92},
        {SCRIPT_ADD, 0x93},
        {SCRIPT_SUB, 0x94},
        {SCRIPT_BOOLAND, 0x9a},
        {SCRIPT_BOOLOR, 0x9b},
        {SCRIPT_NUMEQUAL, 0x9c},
        {SCRIPT_NUMEQUALVERIFY, 0x9d},
        {SCRIPT_NUMNOTEQUAL, 0x9e},
        {SCRIPT_LESSTHAN, 0x9f},
        {SCRIPT_GREATERTHAN, 0xa0},
        {SCRIPT_LESSTHANOREQUAL, 0xa1},
        {SCRIPT_GREATERTHANOREQUAL, 0xa2},
        {SCRIPT_MIN, 0xa3},
        {SCRIPT_MAX, 0xa4},
        {SCRIPT_WITHIN, 0xa5},
        {SCRIPT_CHECKSIG, 0xac},
        {SCRIPT_CHECKSIGVERIFY, 0xad},
        {SCRIPT_CHECKMULTISIG, 0xae},
        {SCRIPT_CHECKMULTISIGVERIFY, 0xaf},
        {SCRIPT_CHECKHEIGHTVERIFY, 0xb1},
        {SCRIPT_CHECKAGEVERIFY, 0xb2},
        {SCRIPT_SHAKE256, 0xc0},
    };
    const uint8_t nothing_is_not[] = {SCRIPT_0, SCRIPT_NOT};
    struct placed placed = place(nothing_is_not, sizeof nothing_is_not, nullptr, 0);
    uint32_t wanted;

    for (size_t n = 0; n < COUNT(numbers); n++) {
        CHECK(numbers[n].operation == numbers[n].number);
    }
    // The item of no bytes, by its name: it is false.
    CHECK(runs(&placed, 0, 0, 0, SCRIPT_KEY_BYTES, &wanted));
    unplace(&placed);
}

static void test_digest(void)
{
    static uint8_t program[SCRIPT_PROGRAM_MAX];
    uint8_t expected[SCRIPT_DIGEST_BYTES];
    uint8_t digest[SCRIPT_DIGEST_BYTES + GUARD];
    uint8_t key_program[SCRIPT_KEY_PROGRAM + GUARD];
    const size_t lengths[] = {0, SCRIPT_KEY_PROGRAM, SCRIPT_PROGRAM_MAX};

    // The digest of a key, which is what a program names the key by: of
    // each key of the tests, as the model has it.
    for (size_t k = 0; k < SCRIPT_TEST_KEYS; k++) {
        struct check_piece key = check_piece(SCRIPT_KEY_BYTES, false);

        memcpy(key.at, keys + k * SCRIPT_KEY_BYTES, SCRIPT_KEY_BYTES);
        memset(digest, UNWRITTEN, sizeof digest);
        script_key_digest(digest, key.at);
        CHECK(all_bytes(digest + SCRIPT_DIGEST_BYTES, GUARD, UNWRITTEN));
        CHECK_BYTES(digest, named + k * SCRIPT_DIGEST_BYTES, SCRIPT_DIGEST_BYTES);
        check_piece_free(&key);
    }

    // The program of a key is the digest of the key and the operation that
    // asks for it.
    memset(key_program, UNWRITTEN, sizeof key_program);
    script_key_program(key_program, keys);
    CHECK(all_bytes(key_program + SCRIPT_KEY_PROGRAM, GUARD, UNWRITTEN));
    CHECK(key_program[0] == SCRIPT_DIGEST_BYTES);
    CHECK_BYTES(key_program + 1, named, SCRIPT_DIGEST_BYTES);
    CHECK(key_program[SCRIPT_KEY_PROGRAM - 1] == SCRIPT_CHECKSIG);

    for (size_t v = 0; v < COUNT(script_digests); v++) {
        struct check_piece piece = check_piece(lengths[v], false);

        if (v == 1) {
            memcpy(program, key_program, SCRIPT_KEY_PROGRAM);
        } else {
            fill_pattern(program, sizeof program);
        }
        if (lengths[v] != 0) {
            memcpy(piece.at, program, lengths[v]);
        }
        memset(digest, UNWRITTEN, sizeof digest);
        script_digest(digest, piece.at, lengths[v]);
        CHECK(all_bytes(digest + SCRIPT_DIGEST_BYTES, GUARD, UNWRITTEN));
        CHECK(unhex(expected, sizeof expected, script_digests[v]) == sizeof expected);
        CHECK_BYTES(digest, expected, sizeof expected);
        check_piece_free(&piece);
    }
}

// The program of a key spends where the key signed, and asks for no
// other.
static void test_key_program(void)
{
    uint8_t program[SCRIPT_KEY_PROGRAM];
    uint32_t wanted;

    for (size_t k = 0; k < SCRIPT_TEST_KEYS; k++) {
        struct placed placed;

        script_key_program(program, keys + k * SCRIPT_KEY_BYTES);
        placed = place(program, sizeof program, nullptr, 0);
        CHECK(runs(&placed, 0, 0, SCRIPT_TEST_KEYS, WIDE, &wanted));
        CHECK(wanted == (uint32_t)1 << k);
        CHECK(runs(&placed, 0, 0, k, WIDE, &wanted) == false);
        CHECK(runs(&placed, 0, 0, k + 1, SCRIPT_KEY_BYTES, &wanted));
        CHECK(wanted == (uint32_t)1 << k);
        unplace(&placed);
    }
}

struct call {
    const struct script_vector *vector;
};

static void run_vector(void *argument)
{
    static uint8_t program[PROGRAM];
    static uint8_t given[GIVEN];
    static uint8_t bits[WANTED];
    const struct script_vector *vector = ((const struct call *)argument)->vector;
    const struct script_asked asked = {
        .height = vector->height,
        .age = vector->age,
        .keys = keys,
        .stride = SCRIPT_KEY_BYTES,
        .signers = vector->signers,
        .wanted = bits,
    };
    const size_t program_len = unhex(program, sizeof program, vector->program);
    const size_t given_len = unhex(given, sizeof given, vector->given);

    CHECK(script_run(program, program_len, given, given_len, &asked) == vector->spends);
}

// The stack that a run takes stays below 32 KiB, as every function of the
// product does on the processor: for a program that fills the stack of
// items, and for one that computes digests.
static void test_stack(void)
{
    enum : size_t { MOST = 32 * 1024 };
    static const char *const names[] = {"a full stack", "a key of a tree", "the longest item"};

    for (size_t n = 0; n < COUNT(names); n++) {
        struct call call = {nullptr};

        for (size_t v = 0; v < COUNT(script_vectors); v++) {
            if (strcmp(script_vectors[v].name, names[n]) == 0) {
                call.vector = &script_vectors[v];
            }
        }
        CHECK(call.vector != nullptr);
        if (call.vector != nullptr) {
            CHECK(check_stack(run_vector, &call).len < MOST);
        }
    }
}

void test_script(void)
{
    for (size_t k = 0; k < SCRIPT_TEST_KEYS; k++) {
        CHECK(unhex(keys + k * SCRIPT_KEY_BYTES, SCRIPT_KEY_BYTES, script_test_keys[k]) ==
              SCRIPT_KEY_BYTES);
        CHECK(unhex(named + k * SCRIPT_DIGEST_BYTES, SCRIPT_DIGEST_BYTES,
                    script_test_named[k]) == SCRIPT_DIGEST_BYTES);
        // Between two keys lie bytes that are those of no key.
        memset(keys_wide + k * WIDE, 0xa5, WIDE);
        memcpy(keys_wide + k * WIDE, keys + k * SCRIPT_KEY_BYTES, SCRIPT_KEY_BYTES);
    }

    test_vectors();
    test_numbers();
    test_longest();
    test_digest();
    test_key_program();
    test_stack();
}
