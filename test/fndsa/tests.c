// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

#include "crypto/fndsa.h"

#include "test/check.h"
#include "test/fndsa/vectors.h"
#include "test/suites.h"

#include <string.h>

// The tests of what fndsa.h offers: whether a signature holds. The answers
// are those of vectors.h. A key, a message and a signature lie in memory of
// their own for every call, each up against pages that the process may not
// touch, so a read beside any of them ends the tests.

enum : size_t {
    // The longest message of a vector.
    MESSAGE_ROOM = 1024,
};

#define COUNT(array) (sizeof(array) / sizeof((array)[0]))

static_assert(FNDSA_PUBLIC_KEY_BYTES == 1793 && FNDSA_SIGNATURE_BYTES == 1280);

// The bytes of a vector.
struct loaded {
    struct check_piece key;
    struct check_piece message;
    struct check_piece signature;
    size_t message_len;
};

// Brings a vector into memory: with `before`, each part against the pages
// before it, and against those behind it otherwise.
static void load(struct loaded *loaded, const struct fndsa_vector *vector, bool before)
{
    static uint8_t message[MESSAGE_ROOM];

    loaded->message_len = unhex(message, sizeof message, vector->message);
    loaded->key = check_piece(FNDSA_PUBLIC_KEY_BYTES, before);
    loaded->message = check_piece(loaded->message_len, before);
    loaded->signature = check_piece(FNDSA_SIGNATURE_BYTES, before);
    CHECK(unhex(loaded->key.at, FNDSA_PUBLIC_KEY_BYTES, vector->key) == FNDSA_PUBLIC_KEY_BYTES);
    CHECK(unhex(loaded->signature.at, FNDSA_SIGNATURE_BYTES, vector->signature) ==
          FNDSA_SIGNATURE_BYTES);
    if (loaded->message_len != 0) {
        memcpy(loaded->message.at, message, loaded->message_len);
    }
}

static void unload(struct loaded *loaded)
{
    check_piece_free(&loaded->key);
    check_piece_free(&loaded->message);
    check_piece_free(&loaded->signature);
}

static bool holds(const struct loaded *loaded)
{
    return fndsa_verify(loaded->key.at, loaded->message.at, loaded->message_len,
                        loaded->signature.at);
}

// Every vector, with nothing readable behind its parts and then with
// nothing readable before them. A message of no bytes is given as no
// memory at all.
static void test_vectors(void)
{
    size_t held = 0;

    for (size_t i = 0; i < COUNT(fndsa_vectors); i++) {
        for (unsigned before = 0; before < 2; before++) {
            struct loaded loaded;

            load(&loaded, &fndsa_vectors[i], before != 0);
            CHECK(loaded.message_len != 0 || loaded.message.at == nullptr);
            CHECK(holds(&loaded) == fndsa_vectors[i].holds);
            // The same call gives the same answer.
            CHECK(holds(&loaded) == fndsa_vectors[i].holds);
            unload(&loaded);
        }
        held += fndsa_vectors[i].holds;
    }
    // Both verdicts are among the vectors.
    CHECK(held >= 8 && COUNT(fndsa_vectors) - held >= 5);
}

// The changes of vectors.h.
static void test_changes(void)
{
    for (size_t i = 0; i < COUNT(fndsa_changes); i++) {
        const struct fndsa_change *const change = &fndsa_changes[i];
        struct loaded loaded;

        CHECK(change->vector < COUNT(fndsa_vectors) && change->part < 3);
        load(&loaded, &fndsa_vectors[change->vector], false);
        uint8_t *const part = change->part == 0   ? loaded.key.at
                              : change->part == 1 ? loaded.signature.at
                                                  : loaded.message.at;
        const size_t len = change->part == 0   ? (size_t)FNDSA_PUBLIC_KEY_BYTES
                           : change->part == 1 ? (size_t)FNDSA_SIGNATURE_BYTES
                                               : loaded.message_len;

        // The vector holds as it is, whatever its change does.
        CHECK(holds(&loaded));
        for (size_t at = 0; at < sizeof change->mask; at++) {
            if (change->mask[at] != 0) {
                CHECK(change->at + at < len);
                part[change->at + at] ^= change->mask[at];
            }
        }
        CHECK(holds(&loaded) == change->holds);
        unload(&loaded);
    }
}

// One bit changed in every byte of a key and of a signature in turn.
static void test_flipped(void)
{
    struct loaded loaded;
    size_t held = 0;

    load(&loaded, &fndsa_vectors[0], false);
    for (size_t at = 0; at < FNDSA_PUBLIC_KEY_BYTES; at++) {
        loaded.key.at[at] ^= (uint8_t)(1 << at % 8);
        held += holds(&loaded);
        loaded.key.at[at] ^= (uint8_t)(1 << at % 8);
    }
    for (size_t at = 0; at < FNDSA_SIGNATURE_BYTES; at++) {
        loaded.signature.at[at] ^= (uint8_t)(1 << at % 8);
        held += holds(&loaded);
        loaded.signature.at[at] ^= (uint8_t)(1 << at % 8);
    }
    CHECK(held == FNDSA_FLIPPED_HOLD);
    // Every bit is back where it was.
    CHECK(holds(&loaded));
    unload(&loaded);
}

static void run_verify(void *argument)
{
    CHECK(holds(argument));
}

// What a verification takes of the stack: less than the 32 KiB that a
// function of the product may take.
static void test_stack(void)
{
    enum : size_t { MOST = 32 * 1024 };
    struct loaded loaded;

    load(&loaded, &fndsa_vectors[0], false);
    CHECK(check_stack(run_verify, &loaded).len < MOST);
    unload(&loaded);
}

void test_fndsa(void)
{
    test_vectors();
    test_changes();
    test_flipped();
    test_stack();
}
